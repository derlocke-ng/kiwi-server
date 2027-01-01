"""The fleet between this computer and the control node (the host with the `control` module):
`control push` sends it there, `control pull` brings it back. The control node works on its
copy (an apply from the phone, an enroll), so each side remembers the state both had at the
last sync; two sides that both changed become one copy file by file (merge.py), and only a
file both changed is for a person: --keep says which side counts for it. A copy with no last
sync to go by keeps everything of both sides and names what only one had.

What travels: the encrypted store (secrets.age, secrets.recipients), control/salt for password networks, and the
fleet file and federation.yaml encrypted for the store's recipients (fleet.yaml.age): the
fleet file names every machine and may hold passwords. Nothing rests on the node in the
clear; it opens all of it into RAM with its password (control.py). Not output/, not the
node's own control/ files.
"""
import base64
import contextlib
import hashlib
import hmac
import http.client
import io
import json
import os
import time
import re
import secrets
import shlex
import socket
import ssl
import sys
import tarfile
import threading
import urllib.parse

from . import fleetstate, mediaexpiry, remote, store as storemod, storeopen, util
from .util import KiwiError

PLAIN = ("fleet.yaml", "federation.yaml")                    # encrypted on the way: <name>.age on the node
AS_IS = ("secrets.age", "secrets.recipients", "control/salt")
ON_NODE = tuple(n + ".age" for n in PLAIN) + AS_IS
STAMP = "control/synced"
CHANGED_NOW = "the control node's network data changed just now: %s again"

# the node's side: sha256sum lines of its files that exist, in this order
REMOTE_DIGEST = ("cd %(dir)s 2>/dev/null || exit 0; [ -f secrets.age ] || exit 0; "
                 "for f in " + " ".join(ON_NODE) + "; do [ -f $f ] && sha256sum $f; done | sha256sum | cut -d' ' -f1")
# On a control node, the revisions its controllers synced with, the newest last (a synced folder's stand in its manifest).
# One it lacks at a controller's next sync: its data is from before that sync (restored from a backup, or its spare took over
# without the last minutes), and what is missing there was not removed there.
KNOWN, KNOWN_MOST = "control/revisions", 500
UNFINISHED = ".unfinished"      # beside the record of the last sync: one began to write here and has not noted its end
_known_lock = threading.Lock()



def _update_it():
    """Where an old control node is updated: the page's button in an app, the command in a terminal."""
    return util.do("Update network on its page", "update it (kiwi-server apply <network> <its machine> --update)")

def control_host(fleet, name=None):
    hosts = [h for h in fleet.hosts.values() if "control" in (h.modules or [])]
    if name:
        hosts = [h for h in hosts if h.name == name]
    if len(hosts) != 1:
        raise KiwiError("which control node? %s" % (
            "no machine runs the control app" if not hosts else "several do: --to <machine>"))
    return hosts[0]


def remote_dir(host):
    path = "%s/kn-control" % (host.role_settings.get("docker_dir") or "/home/user/docker")
    return "./" + path if path.startswith("-") else path     # also for cd and find, where quoting alone does not help


def _local(fleet_dir, fleet_name, name):
    return os.path.join(fleet_dir, fleet_name if name == "fleet.yaml" else name)


def here_digest(fleet_dir, fleet_name):
    """This side's state: the files as they are here (the fleet file in the clear)."""
    h = hashlib.sha256()
    for name in PLAIN + AS_IS:
        path = _local(fleet_dir, fleet_name, name)
        if os.path.isfile(path):
            h.update(("%s  %s\n" % (util.sha256_file(path), name)).encode())
    return h.hexdigest()


def blobs_digest(blobs):
    """What REMOTE_DIGEST will say once these are the node's files."""
    h = hashlib.sha256()
    for name in ON_NODE:
        if name in blobs:
            h.update(("%s  %s\n" % (hashlib.sha256(blobs[name]).hexdigest(), name)).encode())
    return h.hexdigest()


def pack(blobs):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in blobs.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o600
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _stamp(fleet_dir, name=STAMP):
    """(this side's digest, the other side's digest) at the last sync."""
    p = os.path.join(fleet_dir, name)
    parts = util.read_text(p).split() if os.path.isfile(p) else []
    return (parts[0], parts[1]) if len(parts) > 1 else ("", "")


def _unfinished(fleet_dir, way):
    os.makedirs(os.path.join(fleet_dir, "control"), mode=0o700, exist_ok=True)
    util.write_text(os.path.join(fleet_dir, way + UNFINISHED), "", 0o600)


def _set_stamp(fleet_dir, here, there, name=STAMP, before=()):
    """Both sides are one now: `here` and `there` are their digests. What they hold comes after it (_save_base), and ends the sync.
    `before`: the revisions a synced folder had before `there` (_folder_before)."""
    _unfinished(fleet_dir, name)
    util.write_text(os.path.join(fleet_dir, name), "%s %s\n%s" % (here, there, "".join(x + "\n" for x in before)), 0o600)


def known(fleet_dir):
    p = os.path.join(fleet_dir, KNOWN)
    return util.read_text(p).split() if os.path.isfile(p) else []


def _with(revisions, *more):
    """The list with these at its end, each once, the oldest dropped."""
    more = [x for x in dict.fromkeys(more) if x]
    return ([x for x in revisions if x not in more] + more)[-KNOWN_MOST:]


def note_known(fleet_dir, *revisions):
    """On the control node: a controller has these from here on (KNOWN)."""
    with _known_lock:
        had = known(fleet_dir)
        if all(not x or x in had for x in revisions):
            return
        os.makedirs(os.path.join(fleet_dir, "control"), mode=0o700, exist_ok=True)
        util.write_text(os.path.join(fleet_dir, KNOWN), "\n".join(_with(had, *revisions)) + "\n", 0o600)


def _note_there(*revisions):
    """note_known over SSH, in the node's folder."""
    return "(umask 077; for r in %s; do grep -qxF \"$r\" %s 2>/dev/null || echo \"$r\" >> %s; done) 2>/dev/null || true" % (
        " ".join(revisions), KNOWN, KNOWN)


def remote_state(tgt, rdir, then=""):
    """(the digest of the node's files, or ''; whether the node knows this controller's last sync, `then`)."""
    at = {"dir": shlex.quote(rdir)}
    said = remote.run(tgt, "d=$(%s); [ -n \"$d\" ] || exit 0; echo \"$d\"; cd %s; grep -qxF %s %s 2>/dev/null && echo known; %s"
                      % (REMOTE_DIGEST % at, at["dir"], shlex.quote(then or "-"), KNOWN, _note_there('"$d"'))).decode().split()
    return (said[0] if said else ""), "known" in said[1:]


def _store(fleet_dir, key=None):
    return _store_and_key(fleet_dir, key)[0]


def _store_and_key(fleet_dir, key):
    """This side's store, saved, with a salt only for a password network."""
    st = storemod.Store(fleet_dir)
    if not st.exists():
        raise KiwiError("the control node takes the secrets only as the secret store: %s first" % util.do("Protect", "kiwi-server secrets init"))
    st.sync()               # what the open tree holds is in secrets.age now
    salt = os.path.isfile(os.path.join(fleet_dir, "control", "salt"))
    if st.is_open():
        mode = storeopen.mode(st)
    elif not salt and "control" in dict(st.ways()):
        # A controller has no opening file. Read the encrypted record once and keep the key for this sync only.
        from . import merge
        key = key or storemod.keyring_key(st.store_id())
        mode = storeopen.tree_mode(merge.local_tree(fleet_dir, "", (), identity=key))
    else:
        mode = "password"
    if salt and mode == "accounts":
        raise KiwiError("The opening file does not match the network.")
    if not salt and mode == "password":
        raise KiwiError("no network password yet: %s" % util.do("set it first", "kiwi-server serve <network> --set-password"))
    return st, key


def _fetch(tgt, rdir):
    """The node's files as they travel: {name: bytes}."""
    data = remote.run(tgt, "cd %s && tar -cz $(for f in %s; do [ -f $f ] && echo $f; done)"
                      % (shlex.quote(rdir), " ".join(ON_NODE)))
    got = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for m in tar.getmembers():
                if m.isfile() and m.name in ON_NODE:
                    got[m.name] = tar.extractfile(m).read()
    except (tarfile.TarError, EOFError, OSError):
        raise KiwiError("Cannot read the network data from the control node")
    return got


def push(fleet, host, tgt, force=False, identity=None, keep=None):
    fleet_dir, fleet_name = os.path.dirname(fleet.path), os.path.basename(fleet.path)
    rdir = remote_dir(host)
    st, identity = _store_and_key(fleet_dir, identity)
    _here, then = _stamp(fleet_dir)
    there, knows = remote_state(tgt, rdir, then)
    if there and there != then and not force:
        # another controller's push since this copy's last sync, or before its first; an apply or an enroll there, or only its
        # own save of the same content (it encrypts anew): the two copies become one here, file by file, and that one goes there
        key = identity or storemod.keyring_key(st.store_id())
        if not key:
            raise KiwiError("the control node's network data is another than at this controller's last sync with it: %s"
                            % util.do("Sync now, with the secret store open", "kiwi-server control pull first, or push --force to overwrite it"))
        _reconcile(fleet_dir, fleet_name, st, _fetch(tgt, rdir), key, "the control node's network data", keep=keep, back=bool(then) and not knows)
    here = here_digest(fleet_dir, fleet_name)       # (before it is read: what somebody writes here from now on goes with the next push)
    blobs = _blobs(fleet_dir, fleet_name, st)
    d = blobs_digest(blobs)
    now = "" if force else ("if [ \"$(%s)\" != %s ]; then echo changed; exit 0; fi; "
                            % (REMOTE_DIGEST % {"dir": shlex.quote(rdir)}, shlex.quote(there)))
    # one push at a time there, and only one that holds the network's files replaces anything (a review, 25 Dec 2026)
    script = ("set -e; d=%(d)s; [ -d \"$d\" ] || install -d -m 0700 \"$d\"; "
              # A slow connection holds no save. Only take away a folder whose receiving shell is gone.
              "case $d in /*) ;; *) d=\"$PWD/$d\";; esac; "
              "for old in \"$d\"/.incoming.??????????; do [ ! -L \"$old\" ] && [ -f \"$old/.kiwi-push\" ] || continue; "
              "(flock -n 7 && rm -rf \"$old\") 7<\"$old\" || true; done; "
              "incoming=$(mktemp -d \"$d/.incoming.XXXXXXXXXX\"); trap 'rm -rf \"$incoming\"' EXIT; trap 'exit 1' HUP INT TERM; "
              "exec 7<\"$incoming\"; flock 7; : >\"$incoming/.kiwi-push\"; tar -xz -C \"$incoming\" 7<&-; "
              # forced to the disk before a file takes its name, and the folder after: a power cut
              # a moment after a push left every file here empty
              "find \"$incoming\" -type f -exec sync {} + 2>/dev/null || sync; "
              "kiwi_push_lock() { flock -w 60 \"$1\" || { holder=$(lslocks -no PID,COMMAND,PATH 2>/dev/null | grep -F -- \"$2\" || true); "
              "echo \"After 60 seconds $2 is still held by ${holder:-another process}\" >&2; exit 1; }; }; "
              # As in dir_lock, a reader already there before the first push holds the folder itself.
              "if [ ! -e \"$d/.push.lock\" ]; then exec 8<\"$d\"; kiwi_push_lock 8 \"$d\"; fi; "
              "exec 9>>\"$d/.push.lock\"; kiwi_push_lock 9 \"$d/.push.lock\"; install -d -m 0700 \"$d\" \"$d/control\"; "
              "%(now)scd \"$d\"; "
              "way=control/salt; if [ -f secrets.age ] && [ ! -e control/salt ]; then "
              # Read the name as list_ways does. The parenthesised note is optional, even for the recovery key.
              "kiwi_node_keys() { awk '/^# / && !/who can open/ && !/^# (removed|store): / "
              "{n=substr($0,3); sub(/[(].*/,\"\",n); sub(/^[[:space:]]+/,\"\",n); sub(/[[:space:]]+$/,\"\",n)} "
              "/^age1/{if(n ~ /^(control|recovery|emergency)$/) print n, $0; n=\"\"}' \"$1\" | sort; }; "
              "[ ! -e \"$incoming/control/salt\" ] && [ \"$(kiwi_node_keys secrets.recipients)\" = \"$(kiwi_node_keys \"$incoming/secrets.recipients\")\" ] "
              "|| { echo 'Change the keys on the control node.' >&2; exit 1; }; way=; fi; "
              "for f in fleet.yaml.age secrets.age secrets.recipients $way; do [ -s \"$incoming/$f\" ] || { "
              "echo '%(lacks)s' >&2; exit 1; }; done; "
              "if [ -z \"$way\" ] && ! (cmp -s secrets.age \"$incoming/secrets.age\" && cmp -s secrets.recipients \"$incoming/secrets.recipients\"); "
              "then touch control/open-due; sync -f control/open-due 2>/dev/null || sync; fi; "
              "for f in %(files)s; do if [ -f \"$incoming/$f\" ]; then mv -f \"$incoming/$f\" \"$f\"; else rm -f \"$f\"; fi; done; "
              # nothing of an older layout stays in the clear: a plain fleet file, job logs on disk
              "for f in %(plain)s; do if [ -f \"$f\" ] && [ ! -L \"$f\" ]; then rm -f \"$f\"; fi; done; "
              "rm -rf control/jobs control/status.json; %(known)s; "
              "sync -f \"$d\" 2>/dev/null || sync"
              % {"lacks": "This control node has no network data. Restore a network backup on its control page." if by_accounts(fleet_dir)
                 else "the push came incomplete", "d": shlex.quote(rdir), "files": " ".join(ON_NODE), "plain": " ".join(PLAIN), "now": now,
                 "known": _note_there(*[x for x in (then, d) if x])})
    if remote.run(tgt, script, pack(blobs)).strip() == b"changed":
        raise KiwiError(CHANGED_NOW % util.do("Sync now", "kiwi-server control push"))
    _set_stamp(fleet_dir, here, d)
    _save_base(fleet_dir, fleet_name, st, identity)
    st.drop_before()                # a move to combined keys made here: the node has it now
    return len(blobs)


def pull(fleet, host, tgt, force=False, identity=None, keep=None):
    fleet_dir, fleet_name = os.path.dirname(fleet.path), os.path.basename(fleet.path)
    rdir = remote_dir(host)
    st, identity = _store_and_key(fleet_dir, identity)
    here, then = _stamp(fleet_dir)
    changed_here = here_digest(fleet_dir, fleet_name) != here and not force        # (no last sync: nothing says it is not)
    there, knows = remote_state(tgt, rdir, then)
    if not there:
        raise KiwiError("%s holds no network data yet: %s" % (host.name, util.do("Sync now, on a controller that has it", "kiwi-server control push")))
    if there == then:       # nothing new there; only here: the push sends it (None: this copy is newer)
        _end_cut(fleet_dir, fleet_name, st, identity)
        return None if changed_here else 0
    key = identity or storemod.keyring_key(st.store_id())
    if not key:
        raise KiwiError("pull needs the controller key, and the keyring has none: %s" % util.do(
            "Join as controller…, or open the store with the recovery key", "kiwi-server control pull <network> --identity FILE (the recovery key)"))
    got = _fetch(tgt, rdir)
    if changed_here or not force and (then and not knows or _older_list(st, got) or _written(fleet_dir, fleet_name, st)):      # both changed: push makes one copy of the two and sends it
        return push(fleet, host, tgt, identity=key, keep=keep)
    n, put = _take(fleet_dir, fleet_name, st, got, key, force=force)
    _set_stamp(fleet_dir, put, there)
    _save_base(fleet_dir, fleet_name, st, key)
    return n


# ---- through the control node's API (design/controllers.md) --------------------------------
# A controller needs no shell on the control node: it proves it holds its key by opening a
# challenge encrypted to it, and then fetches or replaces the encrypted fleet by revision.
REMOTE = "control/remote"       # {"url", "name", "store", "address"?} of the control node this copy syncs with
CA = "control/ca.pem"


def node_digest(fleet_dir):
    """The revision of the encrypted fleet in a directory: what REMOTE_DIGEST says there."""
    h = hashlib.sha256()
    found = False
    for name in ON_NODE:
        path = os.path.join(fleet_dir, name)
        if os.path.isfile(path):
            found = True
            h.update(("%s  %s\n" % (util.sha256_file(path), name)).encode())
    return h.hexdigest() if found and os.path.isfile(os.path.join(fleet_dir, "secrets.age")) else ""


VPN_ONLY = "%s opens on the VPN only: turn the VPN on. If it is on, the VPN group of this device may not open it"
VPN_ONLY_MARK = b"content='vpn-only'"
CONNECT_TAKES = 5       # seconds a control node gets to take a connection; what it is asked may take longer
NAME_TAKES = 7          # ... and its name to resolve: more than one DNS server that is away costs (5), less than all of them do


def _dial(address, timeout=None, *more):
    """A connection within CONNECT_TAKES, then `timeout` for each answer: a control node that is off cost the whole time of
    an answer, 60 s, before its machines were asked from here (the owner's network, 24 Dec 2026: 94 s for 8 machines, and the
    app had given up at 90)."""
    limit = timeout if isinstance(timeout, (int, float)) else None
    if remote._lookup(address[0], NAME_TAKES) is None:
        raise socket.gaierror(socket.EAI_AGAIN, "no DNS server answers here")
    sock = socket.create_connection(address, min(limit, CONNECT_TAKES) if limit else CONNECT_TAKES, *more)
    sock.settimeout(limit)
    return sock


class _At(http.client.HTTPSConnection):
    """Connect to an address, check the certificate for the name."""

    def __init__(self, name, address, port, ctx, timeout=60):
        super().__init__(name, port, timeout=timeout, context=ctx)
        self._at, self._ctx = address, ctx

    def connect(self):
        self.sock = self._ctx.wrap_socket(_dial((self._at, self.port), self.timeout), server_hostname=self.host)


class _Http(http.client.HTTPConnection):
    def connect(self):
        self.sock = _dial((self.host, self.port), self.timeout)


class _Https(http.client.HTTPSConnection):
    def __init__(self, name, port, ctx, timeout=60):
        super().__init__(name, port, timeout=timeout, context=ctx)
        self._ctx = ctx

    def connect(self):
        self.sock = self._ctx.wrap_socket(_dial((self.host, self.port), self.timeout), server_hostname=self.host)


class Api:
    """HTTPS to the control node, its certificate checked against the fleet's CA. `address`:
    where to connect when the name does not resolve here (the name still has to match)."""

    def __init__(self, url, ca_file=None, address=None, verify=True):
        self.u = urllib.parse.urlsplit(url.rstrip("/"))
        if self.u.scheme not in ("https", "http"):
            raise KiwiError("the control node's address is a URL: https://control.<domain>")
        self.ca_file, self.address, self.verify = ca_file, address, verify
        self.token = None
        self.timeout = 60
        self.again = False          # login's
        self.page = ""              # the control page's address by the network's settings, as its answer to login said it

    def _connection(self, timeout=None):
        host, port = self.u.hostname, self.u.port
        timeout = timeout or self.timeout
        if self.u.scheme == "http":
            return _Http(self.address or host, port or 80, timeout=timeout)
        ctx = ssl.create_default_context(cafile=self.ca_file) if self.verify else ssl._create_unverified_context()
        if self.address:
            return _At(host, self.address, port or 443, ctx, timeout)
        return _Https(host, port or 443, ctx, timeout)

    def call(self, method, path, body=None, timeout=None, markdown=False):
        """(status, parsed JSON or {}). A Markdown download gives (filename, bytes) on success, JSON on refusal."""
        headers = {"Host": self.u.netloc, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
            if logged_in():             # (read there only when this controller is shared: Control.person_of)
                headers["X-Kiwi-Person"] = logged_in()
        conn = self._connection(timeout) if timeout else self._connection()
        try:
            conn.request(method, (self.u.path or "") + path, body=data, headers=headers)
            r = conn.getresponse()
            raw = r.read()
        except (OSError, ssl.SSLError) as e:
            raise util.NamedError("control-node-silent", "the control node at %s does not answer: %s" % (self.u.netloc, e))
        finally:
            conn.close()
        if markdown and r.status == 200 and r.headers.get_content_type() == "text/markdown":
            return r.status, (r.headers.get_filename() or "incident.md", raw)
        try:
            got = json.loads(raw or b"{}")
        except ValueError:
            # (the reverse proxy's page, before the control node is asked: kiwi-modules reverse-proxy, nginx.conf.j2)
            return r.status, {"error": VPN_ONLY % self.u.netloc, "name": "vpn-only"} if r.status == 403 and VPN_ONLY_MARK in raw else {}
        said = got.get("error") if isinstance(got, dict) else None
        if r.status == 503 and said == "starting":      # (it asks first whether another one took over: Control.looks_first)
            raise KiwiError("the control node at %s is starting: try again in a moment" % self.u.netloc)
        if r.status == 409 and said == "not-in-charge":
            raise util.NamedError("not-in-charge", "%s is the control node now%s" % (got.get("charge") or "another machine", ": " + got["url"] if got.get("url") else ""))
        if r.status == 403 and said == "role" and got.get("closed") is True:    # (it cannot read whose this controller is: no matter of roles)
            got["error"] = "its secret store is closed: open it first"
        return r.status, got

    def fetch(self, path, dest, progress=None, tries=4):
        """A file of the control node's (install media, about 1 GB) into `dest`, readable by its owner only: written beside it
        first, going on where it broke off, checked against the SHA-256 the node says, then put in place."""
        part = dest + ".part"
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        try:
            size = self._fetch_into(part, path, progress, tries)
            os.replace(part, dest)
            return size
        finally:
            if os.path.exists(part):
                os.remove(part)

    def _fetch_into(self, part, path, progress, tries):
        got, sha, size = 0, "", 0
        digest = hashlib.sha256()
        with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
            for n in range(tries):
                headers = {"Host": self.u.netloc}
                if self.token:
                    headers["Authorization"] = "Bearer " + self.token
                if got:
                    headers.update({"Range": "bytes=%d-" % got, "If-Range": '"%s"' % sha})
                conn = self._connection()
                try:
                    conn.request("GET", (self.u.path or "") + path, headers=headers)
                    r = conn.getresponse()
                    if r.status not in (200, 206):
                        try:
                            why = json.loads(r.read() or b"{}").get("error")
                        except (ValueError, AttributeError):
                            why = ""
                        raise KiwiError("the control node did not send the file: %s" % (why or r.status))
                    if r.status == 200 and got:         # (made anew meanwhile: from its start)
                        got, digest = 0, hashlib.sha256()
                        fh.seek(0)
                        fh.truncate()
                    sha = (r.headers.get("X-Content-SHA256") or "").lower()
                    size = got + int(r.headers.get("Content-Length") or 0)
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        fh.write(chunk)
                        digest.update(chunk)
                        got += len(chunk)
                        if progress:
                            progress(got, size)
                except (OSError, http.client.HTTPException) as e:
                    if n == tries - 1:
                        raise util.NamedError("control-node-silent", "the control node stopped sending the file: %s" % e)
                finally:
                    conn.close()
                if size and got >= size:
                    break
        if not sha or got != size or digest.hexdigest() != sha:
            raise KiwiError("the file did not arrive whole (%d of %d bytes): try again" % (got, size))
        return size

    def events(self, path="/api/v1/events"):
        """The control node's changes as they come (server-sent events): ("change", mark) and ("down", {down, say}), the
        machines that go down on purpose (control.down), sent before they go; ("applying", bar or None), the bar of a
        job there, whoever started it (ui.applying).
        Ends with the stream (the node went away, the login ended); KiwiError when it does not open."""
        headers = {"Host": self.u.netloc, "Accept": "text/event-stream"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        conn = self._connection()
        try:
            conn.request("GET", (self.u.path or "") + path, headers=headers)
            r = conn.getresponse()
        except (OSError, ssl.SSLError) as e:
            conn.close()
            raise util.NamedError("control-node-silent", "the control node at %s does not answer: %s" % (self.u.netloc, e))
        if r.status != 200:
            conn.close()
            raise KiwiError("the control node does not send its changes (%d)%s" % (
                r.status, ": it is older than this kiwi-server, update it" if r.status == 404 else ""))
        try:
            kind = ""
            while True:
                line = r.readline()             # a comment every 20 s: the timeout is never reached while it lives
                if not line:
                    return
                line = line.decode(errors="replace").rstrip("\r\n")
                if line.startswith("event:"):
                    kind = line[6:].strip()
                    if kind == "gone":
                        return
                elif line.startswith("data:") and kind in ("change", "down", "applying"):
                    try:
                        got = json.loads(line[5:])
                        yield kind, str(got.get("mark") or "") if kind == "change" else got.get("bar") if kind == "applying" \
                            else {"down": list(got.get("down") or []), "say": got.get("say")}
                    except (ValueError, AttributeError, TypeError):
                        pass
                elif not line:
                    kind = ""
        except (OSError, ssl.SSLError):
            return
        finally:
            conn.close()

    def login(self, name, key, scratch_dir, *, spare=False):
        """Open the node's challenge with this controller's key; the token in it is the pass. `self.again`: to say that
        the other control node is gone (gone_api), which one that was replaced takes too."""
        self.token = None           # a new hello after a 401 must not bring the expired token along
        path = "/api/spare/hello" if spare else "/api/controller/hello"
        hello = {"name": name}
        if not spare:
            hello["can"] = ["store-open"]
        if self.again:
            hello["again"] = True
        for wait in (1, 2, 4, 0):
            code, out = self.call("POST", path, hello)
            if code != 429 or not wait:
                break
            time.sleep(wait)                # too many ask at this moment: it knows us all the same
        out = out if isinstance(out, dict) else {}      # (a proxy's "502" is JSON too)
        if code == 429:
            raise util.NamedError("control-node-silent", "the control node at %s is busy: try again in a moment" % self.u.netloc)
        if code == 403 and out.get("name") == "vpn-only":
            raise util.NamedError("vpn-only", out["error"])
        if code == 503 and out.get("error") == "store-closed" or out.get("closed") is True:
            raise util.NamedError("store-closed", "the secret store of the control node at %s is closed, and only the store says whether %s is a "
                                  "controller: try again in a moment, or open it on the control page" % (self.u.netloc, name))
        if code >= 500:                     # (nothing it says of this controller: the reverse proxy while the control page starts, a fault)
            raise util.NamedError("control-node-silent", "the control node at %s does not answer (%d): try again in a moment" % (self.u.netloc, code))
        if code != 200 or "challenge" not in out:
            raise util.NamedError("unknown-controller", "the control node does not know a controller called %s (not accepted yet, "
                                  "or removed)" % name)
        self.page = str(out.get("page") or "")
        tmp = os.path.join(scratch_dir, ".challenge.age")
        os.makedirs(scratch_dir, mode=0o700, exist_ok=True)
        try:
            util.write_bytes(tmp, base64.b64decode(out["challenge"]), 0o600)
            token = storemod.decrypt_file(key, tmp).decode("utf-8", "replace")
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            raise util.NamedError("control-node-odd", "%s did not answer like a control node. Nothing was sent to it" % self.u.netloc)
        self.token = token

    def opening(self, path, key, network):
        status, reply = self.call("GET", path)
        if status != 200:
            raise util.NamedError("no-opening-key", "This device cannot open the store.")
        return storeopen.unwrap(reply, key, network)

    def open_store(self, key, network):
        path = "/api/store/open"
        status, reply = self.call("POST", path, self.opening(path, key, network))
        if status != 200 or reply.get("open") is not True:
            raise KiwiError("The store did not open.")
        return reply.get("emergency") or {}


def remote_of(fleet_dir):
    p = os.path.join(fleet_dir, REMOTE)
    return json.loads(util.read_text(p)) if os.path.isfile(p) else None


def onion_api(fleet_dir, body, key=None):
    """An onion service changed on the control node as `onion` changes it (POST /api/onion: {what, client, remove,
    anyway, new_address}): the node's data, not a copy (authority.md §1b, step 2). {saved, address, clients, old}."""
    api, _key = api_for(fleet_dir, key, timeout=180)
    status, out = api.call("POST", "/api/onion", body)
    if status in (404, 405):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or change it on its control page "
                        "(Access rules, Onion services)")
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return out


def sources_api(fleet_dir, body, key=None):
    """A module source added, moved on or removed on the control node as its Module sources area does (POST
    /api/modules: {op, url, name, ref}): fetched and checked there, the node's data changes, not a copy (authority.md
    §1b, step 2). What it said."""
    api, _key = api_for(fleet_dir, key, timeout=600)            # (it fetches the repository)
    status, out = api.call("POST", "/api/modules", body)
    if status in (404, 405):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or change it on its control page "
                        "(Module sources)")
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return str(out.get("said") or "")


def link_accept_api(fleet_dir, card, key=None):
    """Another network's link file taken on the control node as its Link network does (POST /api/federation/accept:
    {card, again}; taken again when it is linked already, as `link --accept` does): the node's data changes, not a
    copy (authority.md §1b, step 2). Its row with `network`, the name it is linked under there."""
    api, _key = api_for(fleet_dir, key, timeout=180)
    status, out = api.call("POST", "/api/federation/accept", {"card": card, "again": True})
    if status in (404, 405):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or link it on its control page "
                        "(Linked networks)")
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return out


def link_end_api(fleet_dir, name, key=None):
    """The link with a linked network ends on the control node, as *End link…* of its Linked networks (POST /api/federation/end): the
    node's data changes, not a copy. {ended, apply: the machines that take it with their Apply}."""
    api, _key = api_for(fleet_dir, key, timeout=180)
    status, out = api.call("POST", "/api/federation/end", {"name": name})
    if status in (404, 405) and not (out or {}).get("error"):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or end the link on its control page "
                        "(Linked networks)")
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return out


def link_invite_api(fleet_dir, key=None):
    """This network's link file, made by the control node as its *Download link file* does (POST
    /api/federation/invite): from the node's data, not a copy (authority.md §1b, step 2). The first invite records the outside name."""
    api, _key = api_for(fleet_dir, key, timeout=180)
    status, out = api.call("POST", "/api/federation/invite", {})
    if status in (404, 405) and not (out or {}).get("error"):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or download the link file on "
                        "its control page (Linked networks)")
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    card = (out or {}).get("card")
    if not isinstance(card, str) or not card.strip():
        raise KiwiError("the control node gave no link file")
    return card


def network_ca(fleet_dir, url):
    """This controller's copy of the network's CA (control/ca.pem, written at the join), for `url`. KiwiError without it: the
    system's CAs would take any certificate for the control page's name. (Plain HTTP checks nothing: the tests' servers.)"""
    ca = os.path.join(fleet_dir, CA)
    if url.startswith("https:") and not os.path.isfile(ca):
        raise util.NamedError("no-ca", "the network's CA is not on this controller (%s): join again" % CA)
    return ca


def api_for(fleet_dir, key=None, timeout=None, again=False):
    """(api logged in as this computer, its key) for the control node this copy belongs to. `timeout`: seconds
    for each call (default 60). `again`: as Api.login has it."""
    r = remote_of(fleet_dir)
    if not r:
        raise util.NamedError("not-joined", "this fleet file's folder is joined to no control node: %s" % util.do("Join as controller…", "kiwi-server control join"))
    key = key or storemod.keyring_key(r["store"])
    if not key:
        raise KiwiError("the controller key is not in this controller's keyring: --identity FILE")
    ca = network_ca(fleet_dir, r["url"])
    api = Api(r["url"], ca, r.get("address"))
    api.timeout, api.again = timeout or api.timeout, again
    try:
        api.login(r["name"], key, os.path.join(fleet_dir, "control"))
    except KiwiError as e:
        # a computer at home that is not on the VPN: the name does not open, the machine's address at
        # home does. Its certificate is still checked against the fleet's CA, for the same name. The spare control node may
        # have taken over, and the name leads there only once the masters are applied (control-twice.md)
        if not (util.named(e, "control-node-silent", "does not answer") or util.named(e, "not-in-charge", "is the control node now")):
            raise
        if r.get("next") and answers_at(r["next"], ca, r.get("address")):       # its name changed, and it is not at the one before any more
            api = Api(r["next"], ca, r.get("address"))
            api.timeout, api.again = timeout or api.timeout, again
            api.login(r["name"], key, os.path.join(fleet_dir, "control"))
            note_remote(fleet_dir, url=r["next"], next=None, asked=None)
            return api, key
        for address in elsewhere(fleet_dir):
            api, there = Api(r["url"], ca, address), False
            try:
                status, said = api.call("GET", "/api/charge", timeout=8)        # (a machine that is off costs seconds)
                if address == r.get("address") or status != 200 or said.get("role") != "acting":
                    continue
                api.timeout, there = timeout or api.timeout, True
                api.login(r["name"], key, os.path.join(fleet_dir, "control"))
            except KiwiError as no:
                if there and util.error_name(no) not in (None, "", "control-node-silent"):
                    raise           # (the control node in charge said it: more than that its name leads nowhere)
                continue
            if address in _NAMED:       # (said once: a command that asks for every machine comes here for each)
                return api, key
            _NAMED.add(address)
            if util.named(e, "control-node-silent", "does not answer") and address == home_address(fleet_dir):
                util.note("the control node answers at its LAN address (%s): this controller is not on the VPN" % address)
            else:
                util.note("the control node answers at %s: its name does not lead there" % address)
            return api, key
        raise
    follow_page(fleet_dir, r, api.page)
    return api, key


_NAMED = set()          # the addresses the control node was reached at, said by this process


NEXT_EVERY = 600        # seconds until a new address that did not answer yet is tried again


def note_remote(fleet_dir, **change):
    """What this controller keeps of its control node (control/remote), changed; None takes a value out."""
    now = dict(remote_of(fleet_dir) or {}, **change)
    util.write_text(os.path.join(fleet_dir, REMOTE), json.dumps({k: v for k, v in now.items() if v is not None}) + "\n", 0o600)


def answers_at(url, ca, address=None):
    """Does the control node in charge answer at `url`, with a certificate of the network's CA for that name? Not without
    the CA file."""
    if url.startswith("https:") and not (ca and os.path.isfile(ca)):
        return False
    try:
        status, said = Api(url, ca, address).call("GET", "/api/charge", timeout=5)
    except KiwiError:
        return False
    return status == 200 and isinstance(said, dict) and said.get("role") == "acting"


def follow_page(fleet_dir, r, page):
    """The control node said its page's address, `page`, and this controller knows another one (`r`: control/remote): it takes
    the new one once the control node answers there. Until then it keeps it as `next`, for when the one before is silent: the
    web server has the new name only when its machine is applied, and one of another domain takes the old one's place."""
    from .names import host_in
    if not page or not r["url"].startswith("https://") or page != "https://" + host_in(page):
        return
    if r["url"].rstrip("/") == page:
        if r.get("next"):
            note_remote(fleet_dir, next=None, asked=None)
        return
    if r.get("next") == page and 0 <= time.time() - (r.get("asked") or 0) < NEXT_EVERY:
        return
    try:
        if answers_at(page, os.path.join(fleet_dir, CA), r.get("address")):
            note_remote(fleet_dir, url=page, next=None, asked=None)
            util.note("the control page is at %s now" % page)
        else:
            note_remote(fleet_dir, next=page, asked=int(time.time()))
    except OSError:                 # (a disk that takes nothing: the next call tries again)
        pass


def elsewhere(fleet_dir):
    """Where the control node may answer besides its name: at its machine's addresses, then at its spare's. [] when the
    network file here cannot be read."""
    from . import config, machineagent, spare
    try:
        fleet = config.Fleet.load(next(p for p in (os.path.join(fleet_dir, f) for f in ("fleet.yaml", "fleet.yml")) if os.path.isfile(p)))
        out = [a for h in (machineagent.control_host(fleet), spare.machine(fleet)) if h is not None for a in machineagent.places(h)]
    except (StopIteration, OSError, ValueError, KeyError, TypeError, AttributeError, KiwiError):
        return []
    return list(dict.fromkeys(out))


def home_address(fleet_dir):
    """The control node's fixed address at home, from the fleet file here. None when it has none."""
    import yaml
    try:
        fleet = next(os.path.join(fleet_dir, f) for f in ("fleet.yaml", "fleet.yml") if os.path.isfile(os.path.join(fleet_dir, f)))
        data = yaml.safe_load(util.read_text(fleet)) or {}
    except (StopIteration, OSError, yaml.YAMLError):
        return None
    defaults = data.get("defaults") or {}
    for cfg in (data.get("hosts") or {}).values():
        block = cfg.get(str(cfg.get("role") or defaults.get("role") or "")) if isinstance(cfg, dict) else None
        if isinstance(block, dict) and "control" in (block.get("modules") or []):
            net = dict(defaults.get("network") or {}, **(cfg.get("network") or {}))
            if net.get("address") and not net.get("dhcp", False):
                return str(net["address"]).split("/")[0]
    return None


class AccountCreated(KiwiError):
    """The device failed. Keep the one-time result separate from the error text."""
    def __init__(self, answer):
        super().__init__(answer["error"])
        self.answer = answer


def invite_api(fleet_dir, key=None, person="", account=None):
    """An invite link for one more computer, made by the control node for this one: what the
    page's button makes, without opening the page. It works once, for fifteen minutes. `person`: whose the new one will be."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/invite", account or ({"person": person} if person else {}),
                           **({"timeout": 600} if account else {}))
    if account and out.get("person") and out.get("error"):
        raise AccountCreated(out)
    if status in (404, 405):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or make the controller invite on "
                        "its page (Controllers, Add controller)")
    if status != 200 or "link" not in out:
        raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    # under the address this computer knows the control node by, whatever the node heard itself called
    link = "%s/#join=%s" % (remote_of(fleet_dir)["url"].rstrip("/"), parse_invite(out["link"])[1])
    return dict(out, link=link) if account else link


def invites_api(fleet_dir, withdraw=None, key=None):
    """The invites that are out on the control node, [{id, for, by, made, expires, phone}]; with `withdraw` that one
    is void first (DELETE /api/invites/ID)."""
    api, _key = api_for(fleet_dir, key)
    if withdraw:
        status, out = api.call("DELETE", "/api/invites/%s" % urllib.parse.quote(str(withdraw), safe=""))
    else:
        status, out = api.call("GET", "/api/invites")
    if status in (404, 405) and "error" not in out:
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or use its control page (Controllers)")
    if status != 200:
        raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    return out.get("invites") or []


def logged_in():
    """The account that is logged in at this computer, for a shared controller's lines in the audit log; "" when it has no
    plain name (a domain after an @ is left out)."""
    import getpass
    try:
        name = (os.environ.get("SUDO_USER") or getpass.getuser()).split("@")[0].lower()
    except (OSError, KeyError):
        return ""
    return name if name != "root" and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", name) else ""


def controllers_api(fleet_dir, remove=None, key=None, person=None, admin_here=None):
    """The controllers the control node knows, [{name, words, me, removable, person}] (GET /api/controllers, as its page
    lists them); with `remove` that one is removed first (DELETE /api/controllers/NAME: never the controller asking, the
    control node's own key or the recovery key); with `person` (NAME, ACCOUNT) it is that account's from now on; with
    `admin_here` (NAME, on?) that shared controller's "Admin here" is set (never by itself)."""
    api, _key = api_for(fleet_dir, key)
    if person:
        status, out = api.call("POST", "/api/controllers/%s/person" % urllib.parse.quote(str(person[0]), safe=""), {"person": person[1]})
    elif admin_here:
        status, out = api.call("POST", "/api/controllers/%s/admin-here" % urllib.parse.quote(str(admin_here[0]), safe=""),
                               {"on": bool(admin_here[1])})
    elif remove:
        status, out = api.call("DELETE", "/api/controllers/%s" % urllib.parse.quote(str(remove), safe=""))
    else:
        status, out = api.call("GET", "/api/controllers")
    if status in (404, 405) and "error" not in out:
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or use its control page (Controllers)")
    if status != 200:
        raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    if remove and out.get("warning"):       # (a boot system that still has its SSH key)
        util.warn(out["warning"])
    if out.get("own") and not remove:
        raise util.NamedError("not-an-admin", ADMINS_ONLY)
    return out.get("controllers") or []


ADMINS_ONLY = "Only an admin sees the network's controllers."      # (the control node gives anybody else their own devices, for Kiwi)


def persons_api(fleet_dir, key=None):
    """Who has which controllers and devices ({accounts, persons, choices}, GET /api/persons)."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("GET", "/api/persons?can=new-account")
    if status != 200:
        raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    return out


def join_api(fleet_dir, host, app, pairs=None, key=None):
    """Which account takes over which user of an app's own ({user: account, "-" for nobody}), at the control node (POST /api/accounts/sign-on/HOST/APP), which keeps
    it for the next apply or does it now: {"job": id or ""}. Without pairs, read the question with those choices."""
    api, _key = api_for(fleet_dir, key)
    path = "/api/accounts/sign-on/%s/%s" % (urllib.parse.quote(host, safe=""), urllib.parse.quote(app, safe=""))
    status, out = api.call("GET", path) if pairs is None else api.call("POST", path, {"join": pairs, "enable": False})
    if status in (404, 405) and "error" not in out:
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date first")
    if status != 200:
        raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    return out


def offboard_api(fleet_dir, name, body=None, key=None):
    """Offboarding as the control node has it (POST /api/accounts/offboard/NAME): {} asks, {"rotate": [...]} begins it,
    {"key", "what"} is a word on one line. Without a name: {"open": [...]}, who is being offboarded."""
    api, _key = api_for(fleet_dir, key)
    status, out = (api.call("POST", "/api/accounts/offboard/%s" % urllib.parse.quote(str(name), safe=""), body or {}) if name
                   else api.call("GET", "/api/accounts/offboard"))
    if status in (404, 405) and "error" not in out:
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date first")
    if status != 200:
        raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    return out


def admins_api(fleet_dir, emergency=None, key=None, roles=None):
    """Controllers' Admins as the control node has them (GET /api/controllers, `admins`); with `emergency` ("on"/"off")
    the network password is set to emergencies only, or back to the daily login, first; with `roles` ("on"/"off") the controllers' roles are turned on or off."""
    api, _key = api_for(fleet_dir, key)
    if emergency in ("on", "off"):
        status, out = api.call("POST", "/api/controllers/password", {"emergency_only": emergency == "on"})
        if status != 200:
            raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    if roles in ("on", "off"):
        status, out = api.call("POST", "/api/controllers/roles", {"on": roles == "on"})
        if status != 200:
            raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    status, out = api.call("GET", "/api/controllers")
    if status != 200:
        raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    if out.get("own"):
        raise util.NamedError("not-an-admin", ADMINS_ONLY)
    return out.get("admins") or {"state": "none"}


def scim_api(fleet_dir, what=None, key=None):
    """The control node's SCIM token (GET, POST, DELETE /api/scim/token): {url, made: {made, by} or None}; `what` "new":
    a new token first, in `token` (shown once, the one before ends); "withdraw": the token there ends first."""
    api, _key = api_for(fleet_dir, key)
    method = {"new": "POST", "withdraw": "DELETE"}.get(what or "", "GET")
    status, out = api.call(method, "/api/scim/token", {} if method == "POST" else None)
    if status in (404, 405) and "error" not in out:
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or use its control page (Accounts)")
    if status != 200:
        raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    if method == "GET":
        return out
    status, state = api.call("GET", "/api/scim/token")
    return dict(state if status == 200 and isinstance(state, dict) else {}, **({"token": out["token"]} if out.get("token") else {}))


def spare_way(fleet_dir, url, at):
    """The spare control node's own page (spareweb.py): by its name, else at one of its addresses `at`."""
    ca = network_ca(fleet_dir, url)
    for address in [None] + list(at):
        api = Api(url, ca, address)
        try:
            status, got = api.call("GET", "/api/spare", timeout=8)
        except KiwiError:
            continue
        if status == 200 and got.get("spare"):
            return api
    raise util.NamedError("spare-silent", "the spare control node does not answer at %s" % url)


def spare_says(api):
    """{spare, name, copy_at} of a spare, and {taking, step, error, busy} for who started its takeover (take_over); {} once
    it is the control node (its page asks who is there, or starts)."""
    try:
        status, got = api.call("GET", "/api/spare", timeout=20)
    except KiwiError:
        return {}
    return got if status == 200 and got.get("spare") else {}


def take_over(api, password=None, anyway=False, *, recovery=None, key=None, network=None):
    """The spare takes over, in the background there; `api` may ask how it goes from then on. KiwiError: why it does not."""
    path = "/api/spare/take"
    body = api.opening(path, key, network) if key else {"recovery": recovery} if recovery else {"password": password}
    status, got = api.call("POST", path, dict(body, anyway=bool(anyway)), timeout=120)
    if status != 202:
        raise KiwiError((got or {}).get("error") or "the spare control node refused (%d)" % status)
    api.token = got.get("ticket")


def take_over_here(fleet_dir, api, key=None, anyway=False):
    """The same with this controller's own key, where admins have accounts. False: it is not the key of an admin's device."""
    r = remote_of(fleet_dir) or {}
    if not (r.get("name") and r.get("store")):
        return False
    key = key or storemod.keyring_key(r["store"])
    if not key:
        return False
    try:
        api.login(r["name"], key, os.path.join(fleet_dir, "control"), spare=True)
        take_over(api, anyway=anyway, key=key, network=r["store"])
    except KiwiError as e:
        if util.error_name(e) not in ("unknown-controller", "no-opening-key"):
            raise
        return False
    return True


def gone_api(fleet_dir, key=None):
    """A person says that the other control node is off (POST /api/charge/again): True when this one had waited."""
    api, _key = api_for(fleet_dir, key, timeout=180, again=True)
    status, out = api.call("POST", "/api/charge/again", {})
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return bool(out.get("again"))


def spare_api(fleet_dir, machine=None, key=None):
    """The control node's spare (GET /api/spare): {machine, url, words, sent, choices}; `machine`: that one from now on, ""
    for none (POST)."""
    api, _key = api_for(fleet_dir, key, timeout=180)
    status, out = api.call("GET", "/api/spare") if machine is None else api.call("POST", "/api/spare", {"machine": machine})
    if status != 200 or not isinstance(out, dict):
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return out


def former_api(fleet_dir, remove=None, key=None):
    """[{name, desktops, controllers}]: the control page's former names (GET /api/control/former); `remove`: that one ends (POST)."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("GET", "/api/control/former") if not remove else api.call("POST", "/api/control/former", {"remove": remove})
    if status != 200 or not isinstance(out, dict):
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return out.get("former") or []


def rotation_api(fleet_dir, key=None):
    """The control node's rotations as its page shows them (GET /api/controllers, `rotation`): {ca: {waits, finishes,
    ...}, wireguard: [{name, waits, switch_waits, ...}]}, names and dates only."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("GET", "/api/controllers")
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node did not say who the rotation waits for (%s)" % _said(status, out))
    if out.get("own"):
        raise util.NamedError("not-an-admin", ADMINS_ONLY)
    rot = out.get("rotation") or {}
    if "ca" not in rot and "wireguard" not in rot:
        raise KiwiError("the control node is older than this kiwi-server: finish it on its control page, or bring it up to date")
    return rot


def add_api(fleet_dir, kind, name, group="", manage=False, traffic=None, key=None, vpn=None, tunnel_choice=None, person="", account=None):
    """Add a phone or computer through the control node (POST /api/add, addone.py): what the page's flow
    makes, for the desktop app. A phone that may manage the network gets its one QR code there: the
    invite is the control node's, and so is its one-time place on the VPN, which it takes off by itself."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/add", dict({"kind": kind, "name": name, "group": group, "manage": bool(manage)},
                                                    **({"traffic": traffic} if traffic else {}),
                                                    **({"tunnel_choice": tunnel_choice} if tunnel_choice is not None else {}),
                                                    **({"person": person} if person else {}),
                                                    **({"vpn": bool(vpn)} if vpn is not None else {}), **(account or {})),
                           **({"timeout": 600} if account else {}))
    if account and out.get("person") and out.get("error"):
        raise AccountCreated(out)
    if status in (404, 405):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or add it on its control page")
    if status != 200 or not out.get("name"):
        raise KiwiError(out.get("error") or "the control node refused (%d)" % status)
    return out


def device_change_api(fleet_dir, name, key=None, **changes):
    """A device changed on the control node (PUT /api/devices/NAME): `split`, its tunnel; `tunnel_choice`, whether the person of a
    controller's own phone may change that; `person`, whose it is ("": nobody's). Its {name, split, ...} as it is then."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("PUT", "/api/devices/" + urllib.parse.quote(name, safe=""), changes)
    if status != 200:
        raise KiwiError(_said(status, out))
    return out


def desktop_remove_api(fleet_dir, name, key=None):
    """A desktop out of the network on the control node (DELETE /api/desktops/NAME), as its Remove… on the page:
    the node's data changes, not a copy that is pushed later (authority.md §1b, step 2)."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("DELETE", "/api/desktops/" + urllib.parse.quote(name, safe=""))
    if status == 405:
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or remove it on its control page")
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return out


def accounts_connect_api(fleet_dir, body, key=None):
    api, _key = api_for(fleet_dir, key, timeout=180)
    status, out = api.call("POST", "/api/accounts", body)
    link = body["op"] in ("link", "public-link")
    shown = out.get("shown")
    if status != 200 or out.get("done") != body["op"] or (link and (not isinstance(shown, dict) or not shown.get("value"))):
        why = "The reset link could not be made." if link else "The control node could not connect the app."
        raise KiwiError(out.get("error") or why)
    return out


def masters_api(fleet_dir, body, key=None):
    api, _key = api_for(fleet_dir, key, timeout=600)
    status, out = api.call("POST", "/api/masters", body)
    if status != 200:
        raise KiwiError(out.get("error") or "The control node could not change the masters.")
    return out


def machine_add_api(fleet_dir, body, key=None):
    """A machine added on the control node as its page's Add machine does (POST /api/machines/add: {kind, way, its
    form's fields}): {kind, name, machine, job, next}. The node's data changes, not a copy (authority.md §1b, step 2)."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/machines/add", body)
    if status in (404, 405):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or add it on its control page")
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return out


def access_api(fleet_dir, body, key=None):
    """Who may reach what, changed on the control node as Access rules does (POST /api/access: {who: {name: {reach,
    peers, internet, admin, exit}}}): the node's data, not a copy (authority.md §1b, step 2). {saved: [names]}."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/access", body)
    if status in (404, 405):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or change it on its control page")
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return out


OLDER_DESKTOPS = "the control node is older than this kiwi-server: it takes no desktop's settings yet (Update network)"


def settings_api(fleet_dir, bodies, key=None, on_saved=None):
    """Settings changed on the control node as its page's Settings changes them (POST /api/settings: {host, values,
    clear}, one after the other, as form.doc_changes made them; a desktop's {desktop, settings} or {desktop, install}:
    PUT /api/desktops/NAME/settings or /install, as its Settings save them): the node's data, checked field by field,
    not a copy (authority.md §1b, step 2). {saved: [what changed there], done: how many bodies it took, error, wrong:
    {field: why}, host}: at a refusal the rest is not sent, and `host` ("" for the defaults; a desktop's name) is whose
    field it is. KiwiError when the node cannot be asked before it took any; after that, a failure is said as `error`
    (part of it is saved there). A node older than the desktops' API: `older` true, the rest not sent (Kiwi Server keeps
    those desktops' settings in its file then: review of #750). `on_saved(done, saved)` after each body the node took."""
    api, _key = api_for(fleet_dir, key, timeout=180)
    saved = []
    for done, body in enumerate(bodies):
        desk = str(body.get("desktop") or "")
        host = desk or str(body.get("host") or "")
        what = ("settings" if "settings" in body else "install") if desk else ""
        try:
            if desk:
                status, out = api.call("PUT", "/api/desktops/%s/%s" % (urllib.parse.quote(desk, safe=""), what),
                                       dict(body.get(what) or {}))
                out = dict(out or {}, saved=list(body.get(what) or {})) if status == 200 and isinstance(out, dict) else out
            else:
                status, out = api.call("POST", "/api/settings", {"host": host, "values": body.get("values") or {},
                                                                 "clear": list(body.get("clear") or [])})
            if status in (404, 405) and not (out or {}).get("error"):
                if desk:            # (said, not raised: what came before is saved there, and the desktops can wait here)
                    return {"saved": saved, "done": done, "error": OLDER_DESKTOPS, "wrong": {}, "host": desk, "older": True}
                raise KiwiError("the control node is older than this kiwi-server: bring it up to date, or change it on its "
                                "control page")
            if status in (400, 403, 404, 423) and isinstance(out, dict) and out.get("error"):    # (404: no such machine there)
                # (403: this account may not; 423: the node's accounts are frozen. A refusal, never "not reached": a
                # controller would else save it into its own copy, and the next sync would push it)
                return {"saved": saved, "done": done, "error": "your account may not change settings there" if out["error"] == "role"
                        else str(out["error"]), "wrong": dict(out.get("wrong") or {}), "host": host}
            if status != 200:
                raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
        except Exception as e:  # noqa: BLE001     (after a body it took, whatever broke: part of it is there)
            if not done:
                raise
            return {"saved": saved, "done": done, "error": str(e) if isinstance(e, KiwiError) else "%s: %s" % (type(e).__name__, e),
                    "wrong": {}, "host": host}
        saved += ["%s: %s" % (host, k) if host else k for k in out.get("saved") or []]
        if on_saved:
            on_saved(done + 1, list(saved))
    return {"saved": saved, "done": len(bodies), "error": "", "wrong": {}, "host": ""}


def secrets_keep_api(fleet_dir, key=None):
    """`secrets keep` on the control node (POST /api/secrets/keep): the module passwords written in its fleet data into
    its secret store. What moved there: ["MACHINE: module.key", …]."""
    api, _key = api_for(fleet_dir, key, timeout=120)
    status, out = api.call("POST", "/api/secrets/keep", {})
    if status in (404, 405) and not (out or {}).get("error"):
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date")
    if status != 200:
        raise KiwiError((out or {}).get("error") or "the control node refused (%d)" % status)
    return [str(x) for x in (out or {}).get("moved") or []]


def parse_invite(link):
    """(the control node's URL, the code) of an invite link: https://control.<domain>/#join=<code>."""
    link = (link or "").strip()
    url, sep, frag = link.partition("#join=")
    if not sep or "." not in frag or not url.startswith(("https://", "http://")):
        raise KiwiError("that is not a controller invite (the control page makes one: Controllers, Add controller)")
    return url.rstrip("/"), frag.strip()


def invite_mark(code):
    """The mark of the network's CA that a controller invite's code ends with (util.ca_mark), in lower case. A
    mark of fewer than 32 hex digits is refused: an older kiwi-server's invite ends with 8, and a CA that
    matches 8 digits is made in minutes by whoever answers in the control node's place."""
    mark = code.rsplit(".", 1)[-1].strip().lower()
    if not re.fullmatch(r"[0-9a-f]{1,64}", mark):
        raise KiwiError("that is not a controller invite (the control page makes one: Controllers, Add controller)")
    if len(mark) < util.CA_MARK_DIGITS:
        raise KiwiError("this controller invite is from an older kiwi-server and is not safe to use: make a new one on the "
                        "control page (Controllers, Add controller) once the control node is up to date. Nothing was sent")
    return mark


def join(fleet_dir, link, name, address=None, key_file=None):
    """This computer joins the fleet an invite is from, and fetches it. Makes its key (keyring,
    or key_file), learns the fleet's CA and checks it against all of the invite's mark (invite_mark)
    before sending anything, sends the public key. Returns the name it got."""
    url, code = parse_invite(link)
    mark = invite_mark(code)
    address = address or os.environ.get("KIWI_CONTROL_ADDRESS") or None     # where its name does not resolve
    if os.path.exists(os.path.join(fleet_dir, "secrets.age")) or remote_of(fleet_dir):
        raise KiwiError("%s holds a network already: join into an empty folder" % fleet_dir)
    first = Api(url, address=address, verify=False)     # who this is gets checked next, by the code
    status, out = first.call("GET", "/api/ca")
    if status != 200 or not isinstance(out, dict) or not isinstance(out.get("ca"), str) or not out["ca"] or not out.get("store"):
        raise KiwiError("%s is not a control node, or has no CA to show yet" % url)
    if not hashlib.sha256(out["ca"].encode()).hexdigest().startswith(mark):
        raise KiwiError("the network at %s is not the one this controller invite is from: nothing was sent" % url)
    if key_file and os.path.isfile(key_file):
        raise KiwiError("%s exists: a controller key file is written once" % key_file)
    os.makedirs(os.path.join(fleet_dir, "control"), mode=0o700, exist_ok=True)
    util.write_text(os.path.join(fleet_dir, CA), out["ca"], 0o644)
    api = Api(url, os.path.join(fleet_dir, CA), address)
    # only the CA was checked in that answer: which store it is (the keyring's entry) and its kind of key, over the
    # connection that trusts that CA
    status, out = api.call("GET", "/api/ca")
    if status != 200 or not isinstance(out, dict) or not isinstance(out.get("store"), str) or not out["store"]:
        raise KiwiError("%s is not a control node, or has no CA to show yet" % url)
    held = storemod.keyring_held(out["store"]) if not key_file else None     # (no answer: no new key over what it may hold)
    # one of the other kind is from before the store moved to combined keys: it opens nothing new, and is replaced
    if not key_file and held and storemod.held_pq(held) == bool(out.get("pq")):
        raise KiwiError("a controller key for this network is in this controller's keyring already (it holds the network "
                        "somewhere, or joined before): nothing was sent")
    secret, public = storemod.keygen(bool(out.get("pq")))      # of the store's kind (an older node says none: classic)
    status, got = api.call("POST", "/api/join", {"code": code, "name": name, "key": public, "client": "kiwi-server"})
    if status != 200 or not isinstance(got, dict) or not isinstance(got.get("name"), str) or not got["name"]:
        raise KiwiError(got.get("error") if isinstance(got, dict) and got.get("error") not in (None, "refused") else
                        "the controller invite did not work: it is used, or older than fifteen minutes. Make a new one on the control page (Controllers, Add controller)")
    # only now is the key worth keeping
    return _joined(fleet_dir, url, address, got["name"], out["store"], secret, held, key_file)


def _joined(fleet_dir, url, address, name, store_id, secret, held=None, key_file=None):
    """The control node let this computer in as `name`: its key is kept, then the network data comes. The name."""
    if key_file:
        util.write_text(key_file, secret + "\n", 0o600)
    elif not storemod.keyring_change(store_id, held, secret):
        raise KiwiError("joined as %s, but no keyring took the controller key (secret-tool): remove %s on the "
                        "control page (Controllers) and join again with --identity FILE, on a disk that is encrypted"
                        % (name, name))
    remote = {"url": url, "name": name, "store": store_id}
    if address:
        remote["address"] = address
    util.write_text(os.path.join(fleet_dir, REMOTE), json.dumps(remote) + "\n", 0o600)
    try:
        pull_api(fleet_dir, "fleet.yaml", key=secret)
    except KiwiError as e:
        if util.error_name(e) != "not-an-admin":
            raise
        raise util.NamedError("not-an-admin", "joined as controller %s. The network data comes once an admin has set its person to an admin's "
                                      "account (control page, Controllers): then kiwi-server control pull %s"
                                      % (name, os.path.join(fleet_dir, "fleet.yaml")),
                              page="joined as controller %s. The network data comes with the first sync after an admin has set its "
                                   "person to an admin's account (control page, Controllers)" % name)
    return name


# ---- a phone or computer joins by logging in (docs/design/controllers.md, "Joining is logging in") ----
JOIN_PAGE = re.compile(r"/join/([A-Za-z0-9_-]{32,128})")
SESSION_TOKEN = re.compile(r"[A-Za-z0-9%:._~-]+(\|[A-Za-z0-9._-]*){7}")      # (Control._token; a controller's has no "|": Api.login refuses this one)
JOIN_STATES = ("login", "elsewhere", "yes", "closed", "refused", "over")


def join_login(api, name, key=None, client="kiwi-server", session=False, replace=False):
    """Ask the control node to let this device in by its person's login. `api`: with the network's CA. `key`: the secret half of
    the key it asks with; without one a new key is made, of the store's kind. Returns {name (a taken one gets a number), id, page:
    the address its person logs in at, fingerprint, store, key}. Keep `key` only once join_state says "in", and `id` to this
    device: it answers for this request alone. The same key's next request ends this one.
    `session`: for a shared computer: its person logs in there and nothing joins, no controller and no key to the store. Its `key`
    is for this one login (join_state), and never kept.
    `replace`: the person chose that this one takes the place of their device of that name (join_state's `yours`): its key goes out
    once the new one was used. Without it that one stays, and this one gets the next free name."""
    status, about = api.call("GET", "/api/ca")
    if status != 200 or not isinstance(about, dict) or not isinstance(about.get("store"), str) or not about["store"]:
        raise KiwiError("%s is not a control node, or has no CA to show yet" % api.u.netloc)
    key = key or storemod.keygen(bool(about.get("pq")))[0]
    public = storemod.public_of(key)
    status, got = api.call("POST", "/api/join", dict({"name": name, "key": public, "client": client, "login": True},
                                                  **({"session": True} if session else {}), **({"replace": True} if replace else {})))
    got = got if isinstance(got, dict) else {}
    page = JOIN_PAGE.fullmatch(got["login"]) if isinstance(got.get("login"), str) else None
    if status != 200 or not page or not isinstance(got.get("name"), str) or not got["name"]:
        said = got.get("error")
        raise KiwiError(said if isinstance(said, str) and said != "refused" else
                        "The control node did not take the request. Try again, or join with a controller invite.")
    if got.get("fingerprint") != storemod.fingerprint(public):
        raise KiwiError("%s answered for another key. Nothing was joined." % api.u.netloc)
    return {"name": got["name"], "id": page.group(1), "page": urllib.parse.urlunsplit(api.u[:2] + (api.u.path + page.group(), "", "")),
            "fingerprint": got["fingerprint"], "store": about["store"], "key": key}


def join_state(api, name, ident, key=None):
    """How the request stands, to ask every few seconds: {state, until, by, reason, yours}. `state`: "in" (allowed: Api.login works
    now), "login" (nobody logged in yet), "elsewhere" (nor on another device, where it stands under Controllers), "yes" (waits for a yes from one of `by`: the person's own devices, "admin", "recovery"),
    "closed" (the secret store is closed), "refused" (`reason`: no-role, not-allowed or account-blocked, "" when it says none),
    or "over" (too late, cancelled, or the control node started anew: ask again). `key`: of a request with `session`. Its "in" comes
    once, with `token`: the person's login at the control page, for the cookie the page's own logins have.
    `yours`: the person's device that has the name this one asked with ({name, last}: when it last came, 0: never), told after the login."""
    for wait in (1, 2, 4, 0):
        status, got = api.call("POST", "/api/controller/hello", {"name": name, "join": ident})
        if status != 429 or not wait:
            break
        time.sleep(wait)
    out = {"state": "", "until": 0, "by": [], "reason": "", "yours": None}
    got = got if isinstance(got, dict) else {}
    said = got.get("join")
    if isinstance(said, dict) and isinstance(said.get("yours"), dict):
        out["yours"] = said["yours"]
    if status == 200 and got.get("challenge"):
        return dict(out, state="in", **({"token": _session_token(api, key, got["challenge"])} if got.get("session") is True else {}))
    if status == 404:
        return dict(out, state="over")
    if status != 403:
        raise util.NamedError("control-node-silent", "The control node at %s did not say how the request stands (%d)." % (api.u.netloc, status))
    if not isinstance(said, dict) or said.get("state") not in JOIN_STATES:       # (not this request's: another one has the name now)
        return dict(out, state="refused" if got.get("error") == "refused" else "over")
    return dict(out, state=said["state"], until=said.get("until") or 0, by=[str(n) for n in said.get("by") or []],
                reason=str(said.get("reason") or ""))


def _session_token(api, key, blob):
    """The page's login in the answer to a request with `session`. It goes into a Cookie header, so nothing else passes for one."""
    try:
        token = storemod._decrypt_blob(key, base64.b64decode(blob, validate=True)).decode("ascii") if key else ""
    except (ValueError, TypeError, KiwiError):
        token = ""
    if not SESSION_TOKEN.fullmatch(token):
        raise util.NamedError("control-node-odd", "%s did not answer like a control node. Nobody is logged in." % api.u.netloc)
    return token


def join_recovery(api, ident, recovery):
    """The recovery key as the yes, typed into this device's own window. True: taken; the request goes on (join_state)."""
    status, _got = api.call("POST", "/api/join/%s/recovery" % urllib.parse.quote(ident, safe=""), {"recovery": recovery})
    return status == 200


def join_cancel(api, ident):
    """The request ends now, and no longer counts. True as well when it was over already."""
    status, _got = api.call("POST", "/api/join/%s/cancel" % urllib.parse.quote(ident, safe=""), {})
    return status in (200, 404)


def by_address(url, address=None):
    """The control node at the address a person typed: (its URL, {ca, store, pq}). Nobody gave a code whose end names the CA, so this computer must trust it already (Kiwi Agent, or its certificate from the control page). KiwiError when it does not."""
    url = url.strip()
    url = (url if "://" in url else "https://" + url).removesuffix("/")
    try:
        u = urllib.parse.urlsplit(url)
        host = u.hostname
    except ValueError:
        host = None
    if not host or u.scheme != "https" and not (u.scheme == "http" and host in ("127.0.0.1", "localhost")) or u.path or u.query or u.fragment or u.username:
        raise KiwiError("That is not a control page's address: https://control.<domain>")
    try:
        status, out = Api(url, None, address).call("GET", "/api/ca")
    except KiwiError as e:
        if "CERTIFICATE_VERIFY_FAILED" not in str(e):
            raise
        raise util.NamedError("no-ca", "This computer does not trust the network's CA. Install its certificate first, or join with a controller invite.")
    if status != 200 or not isinstance(out, dict) or not all(isinstance(out.get(k), str) and out[k] for k in ("ca", "store")):
        raise KiwiError("%s is not a control node, or has no CA to show yet" % url)
    return url, out


def own_name():
    """This computer's name as a controller has one: of a host name with other characters what is left (JoinLogins.begin refuses the rest)."""
    return re.sub(r"[^a-z0-9-]+", "-", socket.gethostname().split(".")[0].lower()).strip("-")[:28] or "computer"


def join_by_login(fleet_dir, where, name, address=None, key_file=None, said=lambda what: None, recovery=lambda: "", over=lambda: False, every=3,
                  force=False):
    """This computer joins as its person's: they log in at the control page, and that login is the yes (join_login). `said` hears
    {state: "asked", page, name, fingerprint}, then each state that is new. `recovery()`: a recovery key typed meanwhile, "" for none.
    `over()`: the person gave up. `force`: also over a key this computer has for the network already. Returns the name it got."""
    if os.path.exists(os.path.join(fleet_dir, "secrets.age")) or remote_of(fleet_dir):
        raise KiwiError("%s holds a network already: join into an empty folder" % fleet_dir)
    if key_file and os.path.isfile(key_file):
        raise KiwiError("%s exists: a controller key file is written once" % key_file)
    address = address or os.environ.get("KIWI_CONTROL_ADDRESS") or None
    url, about = by_address(where, address)
    held = storemod.keyring_held(about["store"]) if not key_file else None      # (no answer: nothing is asked, as in join)
    if held and not force and storemod.held_pq(held) == bool(about.get("pq")):
        raise util.NamedError("key-here", "This computer has a key for this network already. A copy of the network that it opens "
                                          "would not open any more. Join again with --force.",
                              page="This computer has a key for this network already. A copy of the network that it opens would not open any more.")
    had_ca = os.path.exists(os.path.join(fleet_dir, CA))
    os.makedirs(os.path.join(fleet_dir, "control"), mode=0o700, exist_ok=True)
    util.write_text(os.path.join(fleet_dir, CA), about["ca"], 0o644)
    api = Api(url, os.path.join(fleet_dir, CA) if url.startswith("https:") else None, address)
    asked, done, joined = None, False, False
    try:
        asked = join_login(api, name)
        if asked["store"] != about["store"]:
            raise KiwiError("%s answered for another network. Nothing was joined." % url)
        said({"state": "asked", "page": asked["page"], "name": asked["name"], "fingerprint": asked["fingerprint"]})
        last, silent = None, 0
        while not over():
            key = recovery()
            if key and not join_recovery(api, asked["id"], key):
                said({"state": "wrong-key"})
            try:
                now, silent = join_state(api, asked["name"], asked["id"]), 0
            except KiwiError:           # (the control node restarts, or the VPN is away for a moment)
                silent += 1
                if silent > 20:
                    raise
                time.sleep(every)
                continue
            if now["state"] == "in":    # (also when it was given up while the answer came: it is a controller there, and only this key uses it)
                done = joined = True
                return _joined(fleet_dir, url, address, asked["name"], asked["store"], asked["key"], held, key_file)
            if over():                  # (nothing of the network is kept here)
                break
            if now != last:
                said(now)
                last = now
            if now["state"] in ("refused", "over"):
                done = True
                raise util.NamedError("join-refused" if now["state"] == "refused" else "join-over", join_why(now["reason"])
                                      if now["state"] == "refused" else "Nobody logged in within the time. Ask again.")
            time.sleep(every)
        raise util.NamedError("join-cancelled", "Nothing was joined.")
    finally:
        if asked and not done:
            with contextlib.suppress(KiwiError):
                join_cancel(api, asked["id"])
        if not joined and not had_ca:           # (an empty folder is what the next try joins into)
            with contextlib.suppress(OSError):
                os.remove(os.path.join(fleet_dir, CA))
                os.rmdir(os.path.join(fleet_dir, "control"))
                os.rmdir(fleet_dir)


JOIN_WHY = {"": "The control node refused this computer.", "no role": "This account has no role in this network. An admin gives it one.",
            "not allowed": "Somebody said no to this computer.", "account blocked": "No device joins with this account until its password changed."}


def join_why(reason):
    return JOIN_WHY.get(str(reason).replace("-", " "), JOIN_WHY[""])


def remember(fleet_dir, url, key=None):
    """The first computer pushed over SSH: from now on it can sync through the control node's
    page like every other one, as the store's way whose key it holds (its keyring's, or `key`).
    Not always `desktop`: a computer that joined another way holds that way's key, and as
    `desktop` the control node's challenge was not its to open (2 Dec 2026)."""
    st = storemod.Store(fleet_dir)
    ca = os.path.join(os.path.realpath(os.path.join(fleet_dir, "secrets")), "ca", "kiwiCA.pem")
    if remote_of(fleet_dir) or not os.path.isfile(ca):
        return
    try:
        key = key or storemod.keyring_key(st.store_id())
        mine = storemod.public_of(key) if key else None
    except KiwiError:
        mine = None
    name = next((n for n, k in st.ways() if k == mine), None)
    if not name:
        util.note("this computer holds no controller key of the secret store: it reaches the control node over SSH only "
                  "(kiwi-server control push … --ssh); Join as controller makes it one")
        return
    util.write_text(os.path.join(fleet_dir, CA), util.read_text(ca), 0o644)
    util.write_text(os.path.join(fleet_dir, REMOTE), json.dumps(
        {"url": url, "name": name, "store": st.store_id()}) + "\n", 0o600)


KEYS_NOTE = os.path.join("control", "keys-change")      # there while the network's files are not encrypted for the store's new keys


def _blobs(fleet_dir, fleet_name, st):
    with st.settled():          # (else the other side would get a list and a store that do not fit)
        return _blobs_now(fleet_dir, fleet_name, st)


def _blobs_now(fleet_dir, fleet_name, st):
    blobs = {}
    for name in PLAIN:
        path = _local(fleet_dir, fleet_name, name)
        if os.path.isfile(path):
            blobs[name + ".age"] = storemod.encrypt_bytes(st.recipients, util.read_bytes(path))
        elif os.path.isfile(path + ".age") and os.path.isfile(os.path.join(fleet_dir, storeopen.FILE)):
            blobs[name + ".age"] = util.read_bytes(path + ".age")
    for name in AS_IS:
        if os.path.isfile(os.path.join(fleet_dir, name)):      # (control/salt: only a fleet with a control node)
            blobs[name] = util.read_bytes(os.path.join(fleet_dir, name))
    return blobs


def seals(fleet_dir, fleet_name):
    """Before the store's keys change: a note, when the network's files lie encrypted beside it (seal). A power cut before that,
    and the control node's next opening does it (Control._open)."""
    if any(os.path.isfile(_local(fleet_dir, fleet_name, name) + ".age") for name in PLAIN):
        util.write_text(os.path.join(fleet_dir, KEYS_NOTE), "", 0o600)


def seal(fleet_dir, fleet_name, st):
    """The network's files that lie encrypted beside the store (on the control node), encrypted again for the store's keys of now."""
    for name in PLAIN:
        path = _local(fleet_dir, fleet_name, name)
        if os.path.isfile(path) and os.path.isfile(path + ".age"):
            util.write_bytes(path + ".age", storemod.encrypt_bytes(st.recipients, util.read_bytes(path)), 0o600)
    with contextlib.suppress(FileNotFoundError):
        os.remove(os.path.join(fleet_dir, KEYS_NOTE))


def _received(got, whole=True):
    """The list of keys from another computer, checked before even asking the keyring about it. Not `whole`: a control node that lost
    its fleet file is repaired by the next controller that syncs, so only the secret store has to be there."""
    if not isinstance(got, dict) or not all(isinstance(got.get(n), bytes) and got[n]
                                            for n in ("secrets.age", "fleet.yaml.age", "secrets.recipients") if whole or n == "secrets.age" or n in got):
        raise KiwiError("The network data is incomplete. Check the fleet file, the secret store and its list of keys")
    if "secrets.recipients" not in got:
        return ""
    try:
        listed = got["secrets.recipients"].decode()
    except UnicodeError:
        raise KiwiError("Cannot read the list of controller keys in secrets.recipients")
    storemod.Store.ways_checked(listed, one_name=False)
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", storemod.list_id(listed)):
        raise KiwiError("Check the secret store's name in secrets.recipients")
    return listed


def _revision_in(out):
    if not isinstance(out, dict) or not isinstance(out.get("revision"), str):
        raise KiwiError("Cannot read the revision of the network data from the control node")
    return out["revision"]


def _api_files(out):
    _revision_in(out)
    try:
        if not isinstance(out.get("files"), dict):
            raise ValueError
        got = {n: base64.b64decode(b, validate=True) for n, b in out["files"].items() if n in ON_NODE}
    except (ValueError, TypeError):
        raise KiwiError("Cannot read the network data from the control node")
    _received(got)
    return got


def _accounts_node(st, accounts, listed):
    """A folder may bring another controller. As over SSH, only the node can replace its own keys and seals."""
    if not os.path.lexists(os.path.join(st.dir, storeopen.FILE)):
        return False
    before, after = dict(st.ways()), dict(st.ways_checked(listed))
    if not accounts or any(before.get(n) != after.get(n) for n in storemod.OWN_WAYS):
        raise KiwiError("Change the store keys on the control node.")
    return True


def _take(fleet_dir, fleet_name, st, got, key, way=STAMP, force=False, came=None):
    """What came from the node or the folder (`way`), opened with this computer's key and put in place."""
    listed = _received(got)
    st.recover_move()

    def nothing_here():
        # A request to join through a folder leaves just its list of keys here. No first pull owns existing settings.
        for name in (*PLAIN, "secrets", "control/salt", "secrets.recipients"):
            path = _local(fleet_dir, fleet_name, name)
            if name == "secrets.recipients" and folder_of(fleet_dir) and os.path.isfile(path) and st.store_id() == storemod.list_id(listed):
                continue
            if os.path.lexists(path) or name in PLAIN and os.path.lexists(path + ".age"):
                raise util.NamedError("changed-here", "%s is already here. Choose an empty folder for this network" % path)
    if not st.exists():
        nothing_here()              # (before anything of ours is made there)
    tmp = util.tmp_name(os.path.join(fleet_dir, "control", ".pull.age"))
    os.makedirs(os.path.dirname(tmp), mode=0o700, exist_ok=True)
    plain = {}
    try:                    # everything is opened before anything here is replaced: the store too (a review, 25 Dec 2026)
        for name in PLAIN:
            if name + ".age" in got:
                util.write_bytes(tmp, got[name + ".age"], 0o600)
                plain[name] = storemod.decrypt_file(key, tmp)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    from . import merge
    accounts = storeopen.tree_mode(merge.store_tree(got["secrets.age"], key)) == "accounts"
    if accounts and "control/salt" in got:
        raise KiwiError("The network data has two ways to open the store.")
    with st.alone():
        # A save while the files were opening belongs with the next sync. It must not disappear under this one.
        original = here_digest(fleet_dir, fleet_name)
        if not force and _written(fleet_dir, fleet_name, st, way):
            raise util.NamedError("changed-here", "the network data changed here while it was coming in. Sync again")
        was_open, had = st.is_open(), st.exists()
        if not had:
            nothing_here()
        before = _tree(fleet_dir, fleet_name, key) if had and way == FOLDER_STAMP and remote_of(fleet_dir) else None
        files, in_ram = {}, {}
        if _accounts_node(st, accounts, listed) and not os.path.exists(os.path.join(fleet_dir, storeopen.DUE)):
            files[os.path.join(fleet_dir, storeopen.DUE)] = (b"", 0o600)
        if force and had and original != _stamp(fleet_dir, way)[0]:
            # The public pull commands save first. Even a change just saved must survive a forced replacement.
            disk = util.read_bytes(st.file)
            if disk != got["secrets.age"] and (not st.changed() or st.written() != hashlib.sha256(disk).hexdigest()):
                st.keep("secrets", disk, encrypted=True)
            for name, data in plain.items():
                path = _local(fleet_dir, fleet_name, name)
                if os.path.isfile(path) and util.read_bytes(path) != data:
                    st.keep(name, util.read_bytes(path))
        # A control node keeps all settings encrypted, including a new federation file with no link yet.
        fleet = _local(fleet_dir, fleet_name, "fleet.yaml")
        protected = (not os.path.exists(fleet) and os.path.isfile(fleet + ".age") or
                     was_open and os.path.islink(fleet) and os.path.realpath(fleet).startswith(os.path.realpath(st.runtime()) + os.sep))
        for name, content in list(plain.items()) + [(n, got[n]) for n in AS_IS if n in got]:
            dest = _local(fleet_dir, fleet_name, name)
            if name in PLAIN and protected:
                if os.path.lexists(dest) and not os.path.islink(dest):
                    raise util.NamedError("changed-here", "%s is already here. Move it aside before taking the new settings" % dest)
                if was_open:
                    in_ram[dest] = (name, content)
                dest, content = dest + ".age", got[name + ".age"]
            util.make_folder(os.path.dirname(dest))
            files[os.path.realpath(dest) if os.path.islink(dest) else dest] = (content, 0o644 if name == "secrets.recipients" else 0o600)
        salt = os.path.join(fleet_dir, "control/salt")
        if accounts and os.path.exists(salt):
            files[salt] = (None, 0o600)
        files[os.path.join(fleet_dir, way + UNFINISHED)] = (b"", 0o600)
        if came is not None:
            keys = [k for _n, k in storemod.list_ways(listed)]
            files[os.path.join(fleet_dir, FOLDER_CAME)] = (storemod.encrypt_to(keys, merge._pack({"came": came})), 0o600)

        def ready():
            # No incoming file has moved. Catch even a direct edit after _written, while staging the pull.
            if here_digest(fleet_dir, fleet_name) != original:
                raise util.NamedError("changed-here", "The network data changed during the pull. Your changes are still in %s. Try again" % fleet_dir)
            if was_open:
                data = storemod.snapshot(st.link) if force and st.changed() else None
                if data is not None:
                    st.keep("secrets", data)
                st.close_kept(data)
        st.swap(files, ready)
        if was_open or not had:
            st.unlock(key)
            for dest, (name, content) in in_ram.items():
                target = os.path.join(st.runtime(), "fleet", name)
                util.write_bytes(target, content, 0o600)
                if os.path.islink(dest):
                    os.remove(dest)
                os.symlink(target, dest)
        if before is not None:
            _brought(fleet_dir, way, _tree(fleet_dir, fleet_name, key), before)
    return len(plain) + len([n for n in AS_IS if n in got]), _digest_of(fleet_dir, fleet_name, dict(plain, **{n: got[n] for n in AS_IS if n in got}))


def _digest_of(fleet_dir, fleet_name, put):
    """here_digest of this copy with `put` ({name: bytes}) as it was put in place: a save right after it goes with the next sync
    (a review, 25 Dec 2026)."""
    h = hashlib.sha256()
    for name in PLAIN + AS_IS:
        path = _local(fleet_dir, fleet_name, name)
        if name in put:
            h.update(("%s  %s\n" % (hashlib.sha256(put[name]).hexdigest(), name)).encode())
        elif os.path.isfile(path):
            h.update(("%s  %s\n" % (util.sha256_file(path), name)).encode())
    return h.hexdigest()


def _tree(fleet_dir, fleet_name, key=None):
    """This copy as {path: bytes}: the fleet files, the store's files (a locked store opened in
    memory with `key`), and the two files that say who may open it."""
    from . import merge
    tree = merge.local_tree(fleet_dir, fleet_name, PLAIN, identity=key)
    if key and not os.path.isfile(_local(fleet_dir, fleet_name, "fleet.yaml")) and os.path.isfile(os.path.join(fleet_dir, storeopen.FILE)):
        for name in PLAIN:
            path = _local(fleet_dir, fleet_name, name) + ".age"
            if os.path.isfile(path):
                tree[name] = storemod.decrypt_file(key, path)
    for name in ("secrets.recipients", "control/salt"):
        path = os.path.join(fleet_dir, name)
        if os.path.isfile(path):
            tree[name] = util.read_bytes(path)
    return tree


def _base(way):
    """What this copy and the other side both held at their last sync: of the control node, or of the synced folder."""
    from . import merge
    return merge.FOLDER_BASE if way == FOLDER_STAMP else merge.BASE


def _save_base(fleet_dir, fleet_name, st, key=None, way=STAMP):
    """What both sides hold now, kept for the next time both have changed (merge.py), and the end of a sync (UNFINISHED). A locked
    store is read in memory with this computer's key. Without one, or when something was written here since (the stamp is not
    this copy's), the older base stays and so does the note: the next merge is more careful, and the next sync writes it (_end_cut)."""
    from . import merge
    if st.exists() and not st.is_open() and not key:
        with contextlib.suppress(KiwiError):
            key = storemod.keyring_key(st.store_id())
    if st.exists():
        if not (st.is_open() or key):
            return
        tree = _tree(fleet_dir, fleet_name, key)
        st.sync()
        if here_digest(fleet_dir, fleet_name) != _stamp(fleet_dir, way)[0]:
            return
        merge.save_base(fleet_dir, st, tree, _base(way))
    with contextlib.suppress(FileNotFoundError):
        os.remove(os.path.join(fleet_dir, way + UNFINISHED))


def _written(fleet_dir, fleet_name, st, way=STAMP):
    """Was something written here since the last sync? Asked again after the other side's files came: a save meanwhile is kept, and
    the two become one."""
    if not st.exists():
        return False
    st.sync()
    return here_digest(fleet_dir, fleet_name) != _stamp(fleet_dir, way)[0]


def _end_cut(fleet_dir, fleet_name, st, key=None, way=STAMP):
    """Nothing is new on either side: when the sync that made them one was cut off before its end, it ends now."""
    if os.path.isfile(os.path.join(fleet_dir, way + UNFINISHED)):
        _save_base(fleet_dir, fleet_name, st, key, way)


def _brought(fleet_dir, way, now, before):
    """A synced folder beside a control node does not know what was removed there: what came from it is named."""
    from . import merge
    came = merge.one_sided(now, before) if way == FOLDER_STAMP and remote_of(fleet_dir) else []
    if came:
        util.warn("new here from the synced folder: %s. The folder does not know what was removed at the control node: remove it again "
                  "then" % ", ".join(came), "one-sided-kept")


def _which_counts(both, saved, out, new, doubt):
    """The question of a merge with a synced folder where one side did not know of a removal, or of a new recovery key: everything that the
    answer decides, by name. `saved`: who saved the folder, a sentence; empty when it is about `doubt` only: what came here through the folder."""
    who_opens, why = bool(saved), []
    if who_opens:
        why.append(saved + ("; it takes out %s" % ", ".join(out) if out else "") + ("; it lets in %s" % ", ".join(new) if new else ""))
    if doubt:
        why.append("This controller has %s from the folder, from before it knew who was removed: maybe of that one. The folder has it no more, or with "
                   "another value" % ", ".join([x for x in doubt if x not in both] or doubt))
    text = "changed on both sides since the last sync: %s. %s. Which counts for that? kiwi-server control push %s" % (
        ", ".join((["who can open the secret store"] if who_opens else []) + both or ["what came through the folder"]), ". ".join(why),
        "--keep here puts this controller's network data there, --keep there takes the folder's changes into it, without who joined only there" if who_opens
        else "--keep here keeps this controller's, --keep there the folder's; everything else is merged either way")
    return util.NamedError("changed-both-sides", "".join(c if c.isprintable() else "?" for c in text))          # (the names are the other side's)


def _came(fleet_dir, key, here):
    """The note of what came here through the folder (merge.came), None without one. When it does not open, everything of the tree `here` may have."""
    from . import merge
    if not os.path.isfile(os.path.join(fleet_dir, FOLDER_CAME)):
        return None
    return (merge.load_base(fleet_dir, key, FOLDER_CAME) or {}).get("came") or merge.came({}, here)


def _note_came(fleet_dir, st, note):
    """Before the files come: what a cut leaves here is noted too."""
    from . import merge
    merge.save_base(fleet_dir, st, {"came": note}, FOLDER_CAME)


def _say_who(fleet_dir, now, here, there=None):
    """Whom the synced folder let into the secret store, and who is out of it, now that its list is the one of the tree `now`: `here` is
    this copy as it was, `there` what it was merged with."""
    from . import merge
    own = {merge.OWN_KEY, *(merge.way_words(n) for n in merge.NEVER_OUT)}
    new, out = merge.new_ways(now, here), merge.left_out(now, here, there or {})
    says = [w + " is the folder's now: the one of before opens nothing that is saved from now on" for w in new if w in own] + [
        w + " of this controller stays: the one in the folder opens nothing that is saved from now on" for w in merge.new_ways(there or {}, now) if w in own]
    new = [w for w in new if w not in own]
    says += (["can open the secret store: %s. Remove who should not" % ", ".join(new)] if new and not remote_of(fleet_dir) else []) + (
        [_out_now(out)] if out else [])                 # (beside a control node _brought says who is new)
    if says:
        util.warn("new through the synced folder: %s" % ". ".join(says), "controllers-changed")


def _out_now(names):
    return "out of it now: %s. Who should be in asks again there (%s) and is accepted here%s" % (", ".join(names), util.do(
        "Sync now, Ask to join", "kiwi-server control join NETWORK --dir FOLDER"), util.do("", ", or: kiwi-server secrets add, then control push"))


def _there_tree(fleet_dir, got, key):
    """The other side's copy as {path: bytes}, opened in memory: as `_tree` says this one."""
    from . import merge
    _received(got, whole=False)
    there = merge.store_tree(got["secrets.age"], key)
    os.makedirs(os.path.join(fleet_dir, "control"), mode=0o700, exist_ok=True)
    tmp = util.tmp_name(os.path.join(fleet_dir, "control", ".merge.age"))
    try:
        for name in PLAIN:
            if name + ".age" in got:
                util.write_bytes(tmp, got[name + ".age"], 0o600)
                there[name] = storemod.decrypt_file(key, tmp)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    for name in ("secrets.recipients", "control/salt"):
        if name in got:
            there[name] = got[name]
    return there


def compare(fleet_dir, fleet_name, got, key, way=STAMP, back=False):
    """What differs between this copy and the other side's (`got`, its files as they travel; `way`: whose last sync; `back`:
    it is from before that), and who changed it since the last sync: merge.differences."""
    from . import merge
    st = storemod.Store(fleet_dir)         # (a synced folder's fleet has no network password: not _store)
    if not st.exists():
        raise KiwiError("this network has no secret store to compare: %s first" % util.do("Protect", "kiwi-server secrets init"))
    st.sync()
    if not key:
        raise KiwiError("this computer has no controller key for the network in its keyring: %s" % util.do("Join as controller…", "--identity FILE"))
    cut = os.path.isfile(os.path.join(fleet_dir, way + UNFINISHED))
    base, there = None if cut else merge.load_base(fleet_dir, key, _base(way)), _there_tree(fleet_dir, got, key)
    older = back and base is not None
    rows = merge.differences(merge.from_before(base, there) if older else base, _tree(fleet_dir, fleet_name, key), there)
    return [dict(x, who="unknown" if x["who"] == "both" else x["who"]) for x in rows] if older else rows


def other_copy(fleet_dir, fleet=None, host=None, tgt=None, key=None):
    """(the other side's files as they travel, whether they are from before this controller's last sync): from the control
    node's API, a synced folder, or over SSH (`fleet`, `host`, `tgt`)."""
    folder = folder_of(fleet_dir)
    _here, then = _stamp(fleet_dir, STAMP if tgt is not None or remote_of(fleet_dir) else FOLDER_STAMP)
    if tgt is not None:
        there, knows = remote_state(tgt, remote_dir(host), then)
        return _fetch(tgt, remote_dir(host)), bool(then) and there != then and not knows
    if remote_of(fleet_dir):
        api, _key = api_for(fleet_dir, key)
        there, back = _revision(api, then)
        status, out = api.call("GET", "/api/fleet")
        if status != 200:
            raise KiwiError("the control node holds no network data, or refused (%s)" % _said(status, out))
        return _api_files(out), back
    if folder:
        manifest, got, there = _in_folder(folder)
        back = bool(then) and there != then
        if back and then in _before(manifest):
            keys = _signing_keys(fleet_dir, storemod.Store(fleet_dir), key)[0]
            back = not _signed_by_all(keys, manifest)
        return got, back
    raise KiwiError("this network is not shared with a control node or a synced folder")


def _older_list(st, got):
    """Whether the other copy lists a key that was removed here and does not know of that removal: its list is an older one,
    and the two are merged also when nothing else changed here."""
    if not st.exists() or "secrets.recipients" not in got:
        return False
    theirs = got["secrets.recipients"].decode(errors="replace")
    knows, keys = storemod.list_removed(theirs), {storemod.key_sum(k) for _n, k in storemod.list_ways(theirs)}
    return any(not back and r[0] in keys and not knows.get(r) for r, back in storemod.list_removed(util.read_text(st.recipients)).items())


def _does_not_load(fleet_dir, tree):
    """Why the network file of this copy does not load, or ""."""
    import yaml
    from . import config, federation
    if "fleet.yaml" not in tree:
        return ""
    try:
        data = yaml.safe_load(tree["fleet.yaml"])
        federation.inject(fleet_dir, data)          # (as Fleet.load reads the file)
        config.Fleet(os.path.join(fleet_dir, "fleet.yaml"), data)
    except KiwiError as e:
        return str(e)
    except (yaml.YAMLError, ValueError, TypeError, KeyError, AttributeError) as e:
        return "%s: %s" % (type(e).__name__, e)
    return ""


def _fits_together(fleet_dir, merged, here, there, other):
    """Two copies that each load, and one that does not when they are joined: nothing is saved on either side. A computer that was away
    for two weeks brought back a standby master that had become a machine of its own; every command then failed on both (31 Dec 2026)."""
    why = _does_not_load(fleet_dir, merged)
    if why and not _does_not_load(fleet_dir, there) and not _does_not_load(fleet_dir, here):
        raise util.NamedError("does-not-fit", "This controller's network data and %s do not fit together (%s). Nothing was saved. kiwi-server control "
                              "pull --force takes the control node's whole; this controller's changes since the last sync go" % (other, why),
                              page="This controller's network data and %s do not fit together (%s). Nothing was saved. Join as controller… takes the "
                                   "control node's whole; this controller's changes since the last sync go" % (other, why))


def _reconcile(fleet_dir, fleet_name, st, got, key, other, keep=None, way=STAMP, back=False, folder=None, its_keys=False):
    """Both copies changed since they last agreed: this copy becomes the two together. `got`
    is the other side's files as they travel. Returns the paths taken from there; raises when
    a file changed on both sides. With no last sync to go by, or with a copy from before it (`back`), what
    only one side has may be new or removed on the other: it stays, and is named. So also after a sync that was
    cut off here (UNFINISHED): this copy may hold what came then, and the record does not say so.
    `folder`: the synced folder it is. What its list of keys may change is said in one place (merge.list_rules).
    `its_keys`: the other side's network password, recovery key and emergency key count, also where only this one changed them."""
    from . import merge
    cut = os.path.isfile(os.path.join(fleet_dir, way + UNFINISHED))
    kept = merge.load_base(fleet_dir, key, _base(way))
    base = None if cut else kept
    try:
        there = _there_tree(fleet_dir, got, key)
    except storemod.WrongKey:
        # moved to combined keys here, and the other copy not yet (its push failed, and another
        # computer saved there since): it opens with this computer's key of before, kept until then
        old = st.key_before() if st is not None else None
        if not old:
            raise _not_accepted(folder) if folder else KiwiError("this controller's key does not open %s: %s" % (other, util.do(
                "Join as controller…",
                "with --identity FILE (the recovery key) the two become one, with push --force this controller's replaces it")))
        there = _there_tree(fleet_dir, got, old)
    here = _tree(fleet_dir, fleet_name, key)
    if not folder and storeopen.tree_mode(there) != storeopen.tree_mode(here):
        raise KiwiError("The way this network opens changed. Keep your local changes and take a fresh copy first.")
    if there == here:       # the same content, only encrypted anew there: nothing to merge
        return []
    ways = merge.folder_ways(here, there, (base or {}).get(merge.WAYS, b"")) if folder else None
    late, alone = merge.late(here, there), back or base is None        # (alone: nothing says what was removed)
    # only the folder's side did not know who was removed: the secrets that were changed here stay. When each side has a removal of its own,
    # nothing says whose secrets are the newer ones: the answer does, and the files are named
    unaware = bool(folder) and late[1]
    # this side did not know who was removed, and the folder's data does not go on from what this one had: what came here through the folder
    # and is not there may be of the one who was removed
    note = _came(fleet_dir, key, here) if folder else None
    doubt = merge.in_doubt(note, here, there) if folder and late[0] and alone else []
    ours = merge.without(here, doubt, there) if keep == "there" else here
    if its_keys:
        ours = merge.with_own_keys(ours, there)
    if unaware and not late[0]:
        base = merge.base_of_late(kept or {}, here, there)
    elif back and base is not None:
        base = merge.from_before(base, there)
    merged, theirs, both = merge.merge(base or {}, ours, there, keep=keep, ways=ways)
    if folder:
        me_out, keys, out, new = merge.list_rules(merged, here, there, storemod.public_of(key))
        if me_out:
            raise _shuts_out(folder)
        if keys and keep == "here":
            merged, theirs, both = merge.merge(base or {}, here, there, keep=keep, ways=merge.own_ways(merged, here, there))
        both = [x for x in keys if x not in both and not keep] + both
        if (unaware or out or new or doubt) and not keep:
            saved = "This controller's signing keys are gone, so it cannot tell whether who saved the folder was removed"
            if late[1]:
                what, removed = merge.not_known(here, there)
                saved = "The folder was saved by a controller that does not know %s%s" % (what, ", or by one that was removed" if removed else "")
            raise _which_counts(both, (unaware or out or new) and saved, out, new, merge.doubt_words(doubt, here, there))
    signs = storemod.folder_keys(merged.get(merge.FOLDER_KEYS), merged.get(merge.WAYS, b"").decode(errors="replace"), apart=all(late))
    if signs:                   # (somebody left the list on one of the two)
        merged[merge.FOLDER_KEYS] = signs
    if both:
        raise util.NamedError("changed-both-sides", "%s: %s. Which counts for that? "
                              "kiwi-server control push --keep here keeps this controller's, --keep there %s; everything "
                              "else is merged either way" % ("another value on each side" if alone or folder and keys else
                                                             "changed on both sides since the last sync", ", ".join(both), other))
    _fits_together(fleet_dir, merged, here, there, other)
    with st.alone():
        # A local save during the merge belongs in the next comparison, before even the record of what came.
        if _tree(fleet_dir, fleet_name, key) != here:
            raise util.NamedError("changed-here", "The network data changed here during the sync. Sync again")
        accounts = storeopen.tree_mode(merged) == "accounts"
        if accounts and "control/salt" in merged:
            raise KiwiError("The network data has two ways to open the store.")
        node = _accounts_node(st, accounts, merged.get(merge.WAYS, b"").decode())
        if folder:
            _note_came(fleet_dir, st, merge.came(here, merged, note))
            if merge.FOLDER_KEYS in merged:         # (written last: until then this side still asks)
                merged[merge.FOLDER_KEYS] = merged.pop(merge.FOLDER_KEYS)
        _unfinished(fleet_dir, way)
        # the merged list of keys first, then the store, encrypted for it: also when only the list changed, and in a store
        # that is closed (put_tree encrypts all of that one)
        listed = merged.get("secrets.recipients")
        other_keys = listed is not None and listed != here.get("secrets.recipients")
        if node and not os.path.exists(os.path.join(fleet_dir, storeopen.DUE)):
            util.write_text(os.path.join(fleet_dir, storeopen.DUE), "", 0o600)
        if other_keys:
            util.write_text(st.changing, "", 0o600)
            util.write_bytes(st.recipients, listed, 0o644)
        if node:         # a closed node has no link into RAM. Never put a plain fleet file on its disk.
            for name in PLAIN:
                path = _local(fleet_dir, fleet_name, name) + ".age"
                if name in merged:
                    util.write_bytes(path, storemod.encrypt_bytes(st.recipients, merged[name]), 0o600)
                elif os.path.isfile(path):
                    os.remove(path)
        plain = [n for n in PLAIN if st.is_open() and os.path.islink(_local(fleet_dir, fleet_name, n))] if node else PLAIN
        merge.put_tree(fleet_dir, fleet_name, plain, merged, st=st)
        dest = os.path.join(fleet_dir, "control/salt")
        if "control/salt" in merged:
            util.make_folder(os.path.dirname(dest))
            util.write_bytes(dest, merged["control/salt"], 0o600)
        elif accounts and os.path.lexists(dest):
            os.remove(dest)
        if st.is_open():
            st.sync()               # (and what the note says)
        elif other_keys:
            os.remove(st.changing)
    # (a file with comments of its own is not merged: it comes whole from the side that counts)
    lost = [x for tree in (here, there) for x in merge.one_sided(tree, merged, base or {})] if keep else []
    left = "Left out by that answer: %s. " % ", ".join(lost) if lost else ""
    if alone:
        sides = ["Only %s: %s. " % (where, ", ".join(what)) for where, what in (
            ("here", merge.one_sided(merged, there)), ("there", merge.one_sided(merged, here))) if what]
        out = merge.left_out(merged, there) if not folder else []
        if out:
            sides.append("Removed on one side, and out now: %s. " % ", ".join(out))
        stay = [p for p in there if unaware and not late[0] and p.startswith("secrets/") and p not in merge.ITS_OWN and here.get(p, there[p]) != there[p]
                and merged.get(p) == here[p]]
        if stay:
            sides.append("Another content there, and this controller's stays: %d file%s in the secret store. " % (len(stay), "s" * (len(stay) != 1)))
        if sides or left:
            why = ("%s was saved by a controller that did not know %s" % (other, merge.not_known(here, there)[0]) if unaware
                   else "%s is from before this controller's last sync (restored from a backup, say)" % other if back
                   else "the last sync with %s was cut off" % other if cut
                   else "this controller has no record of a last sync with %s" % other)
            util.warn("%s, so what only one side had is in both now. %s%sRemove again what was removed before" % (why, "".join(sides), left),
                      "one-sided-kept")
        if folder:
            _say_who(fleet_dir, merged, here, there)
        return theirs
    again = merge.back_in(base, merged, here, there)
    says = ([left + "Add again what is still needed"] if left else []) + (
        ["Removed on one side, and a controller again: %s. Remove again who should not be" % ", ".join(again)] if again else [])
    if says:
        util.warn("the network data is one again. %s" % ". ".join(says), "one-sided-kept")
    if not left:
        _brought(fleet_dir, way, merged, here)
    if folder:
        _say_who(fleet_dir, merged, here, there)
    return theirs


def _numbers(version):
    return tuple(int(x) for x in re.findall(r"\d+", str(version))[:3])


def older_node(fleet_dir, version, key=None, api=None):
    """The control node's version when it is older than `version`, else None. An older one
    does not know a part or a setting that came since: its page then calls the fleet file
    wrong ("unknown module"), though nothing is wrong with it."""
    try:
        api = api or api_for(fleet_dir, key)[0]
        status, out = api.call("GET", "/healthz")
    except (KiwiError, OSError):
        return None
    theirs = out.get("version") if status == 200 else None
    return theirs if theirs and _numbers(theirs) < _numbers(version) else None


def _said(status, out):
    """What the control node gave as its reason (its `error`), else its status: "the fleet is locked:
    log in" said more than "400" (2 Dec 2026)."""
    return (out.get("error") if isinstance(out, dict) and out.get("error") else None) or status


PERSON = "control/person"       # who this computer's person is, as the control node said last: for while it is away


def kind_here(fleet_dir):
    """The network's kind by this copy, also while its store is closed. The list of keys says it: a copy restored from a network backup has
    no salt in either kind."""
    if os.path.isfile(os.path.join(fleet_dir, "control", "salt")):
        return "password"
    try:
        return "accounts" if storemod.CONTROL_OWN in util.read_text(storemod.Store(fleet_dir).recipients) else "password"
    except (OSError, UnicodeError):     # (none, or a damaged one: said where it is read)
        return "password"


def by_accounts(fleet_dir):
    """Do the admins of this copy's network log in with accounts? No network password then."""
    if kind_here(fleet_dir) != "accounts":
        return False
    st = storemod.Store(fleet_dir)
    try:
        return not st.is_open() or storeopen.mode(st) == "accounts"
    except KiwiError:
        return True


# what a network whose admins have accounts changes on the control page alone: it asks for a new login with the second factor there
ON_PAGE = {"recovery": "Admins log in with accounts here. Make the new recovery key on the control page: Controllers, Recovery key, New….",
           "move": "Admins log in with accounts here. Rekey on the control page: Controllers, Rekey to hybrid….",
           "password": "Admins log in with accounts here. There is no network password. For a new login: the control page, Can't log in?"}


def not_on_page(fleet_dir, what):
    """Raises where `what` (of ON_PAGE) is the control page's: before a key is made or a password asked for."""
    if by_accounts(fleet_dir):
        raise util.NamedError("on-the-page", ON_PAGE[what])


def no_second_password(fleet_dir):
    """`serve --set-password` at a controller of a control node that has a network password: another key made here for the control node is one
    it never takes (Control._push_checked), and nothing of this controller would go there any more."""
    st = storemod.Store(fleet_dir)
    if remote_of(fleet_dir) and st.exists() and "control" in dict(st.ways()):
        raise util.NamedError("on-the-page", "Nothing changed. The control node has a network password already. "
                                             "Change it on the control page: Controllers, Rotate keys, Network password.")


def _page_only(status, out, what):
    """The same as the control node says it to a copy from before the change to accounts."""
    if status == 404 and isinstance(out, dict) and out.get("detail") == storeopen.NO_PASSWORD:
        raise util.NamedError("on-the-page", "Nothing changed. " + ON_PAGE[what])


def me_kept(fleet_dir):
    """me_api without asking the control node: the person as it said last."""
    out = {"kind": kind_here(fleet_dir), "person": "", "role": "", "node": "none", "opens": False,
           "locks": os.path.isfile(os.path.join(fleet_dir, "control", "salt")) or bool(remote_of(fleet_dir))}
    try:
        kept = json.loads(util.read_text(os.path.join(fleet_dir, PERSON)))
        out.update({k: str(kept[k]) for k in ("person", "role") if isinstance(kept, dict) and kept.get(k)})
    except (OSError, ValueError):
        pass
    return out


def me_api(fleet_dir, key=None):
    """Whose this computer is: {kind: accounts or password, person, role, node: open, closed, away or none, opens, locks}. `node`: the
    control node's secret store. `opens`: this computer's key can open that now, or, where it is open, its person's role is over since
    the accounts are silent, and opening it with this key makes this computer an admin's again (open_there). `locks`: a lock of Kiwi Server's window has
    something here that ends it. While the control node is away: the person as it said last."""
    out = me_kept(fleet_dir)
    if not remote_of(fleet_dir):
        return out
    try:
        api, _key = api_for(fleet_dir, key, timeout=20)
        status, me = api.call("GET", "/api/me")
        _status, health = api.call("GET", "/healthz")
    except KiwiError:
        return dict(out, node="away")
    if status != 200 or not isinstance(me, dict):
        return dict(out, node="away")
    closed = isinstance(health, dict) and health.get("locked") is True
    if not (closed and me.get("why") == "store-closed"):        # (closed and not even in its copy: it does not know, we may)
        new = {"person": str(me.get("person") or ""), "role": str(me.get("role") or "")}
        if new != {k: out[k] for k in new}:
            util.write_text(os.path.join(fleet_dir, PERSON), json.dumps(new) + "\n", 0o600)
        out.update(new)
    return dict(out, node="closed" if closed else "open", opens=me.get("opens") is True)


def open_there(fleet_dir, key=None):
    """The control node's secret store opened with this computer's key (storeopen.py): an admin's own device, no password.
    Its emergency login {id, name, known} where the accounts are silent for so long that this made it an admin's again, else {}."""
    api, key = api_for(fleet_dir, key)
    return api.open_store(key, remote_of(fleet_dir)["store"])


def status_api(fleet_dir, key=None):
    """The control node's last look at the machines ({hosts, time}), as its page shows it."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("GET", "/api/status")
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node did not give the machines' state (%s)" % _said(status, out))
    return out


def disk_use_api(fleet_dir, host, disk, how, typed="", mark="", fmt="xfs", key=None):
    """Use for data… on the control node (Control.use_disk): the line it wrote into the machine's Data disks."""
    api, _key = api_for(fleet_dir, key, timeout=200)
    status, out = api.call("POST", "/api/machines/%s/disks" % host,
                           {"disk": disk, "how": how, "name": typed, "mark": mark, "format": fmt})
    if status != 200:
        raise KiwiError((out or {}).get("error") if isinstance(out, dict) and out.get("error")
                        else "the control node did not take it (%s)" % status)
    return out


def ack_api(fleet_dir, emergency, key=None):
    """This computer has the emergency: told no more (Control.ack)."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/v1/ack", {"key": emergency})
    if status != 200:
        raise KiwiError("the control node did not take it (%s): %s" % (status, (out or {}).get("error") if isinstance(out, dict) else ""))


def watch_api(fleet_dir, key=None):
    """The control node's changes, one by one, until its stream ends (Api.events)."""
    api, _key = api_for(fleet_dir, key)
    return api.events()


def skip_updates_api(fleet_dir, machine, on):
    api, _key = api_for(fleet_dir)
    status, out = api.call("POST", "/api/updates/skip", {"machine": machine, "on": on})
    if status != 200 or not isinstance(out, dict):
        raise KiwiError(_said(status, out))
    return out


def order_api(fleet_dir, host, what, target="", key=None):
    """An order for a machine's agent, through the control node (machineagent.py): the order."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/orders", {"host": host, "what": what, "target": target})
    if status == 404:
        raise KiwiError("the control node is too old to take jobs: %s" % _update_it())
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node refused: %s" % ((out or {}).get("error") if isinstance(out, dict) else status))
    return out


def unlock_groups_api(fleet_dir, key=None):
    """(the VPN groups with PCs or laptops, every PC and laptop), as the control node's Disk unlock has them now (GET /api/unlock)."""
    api, _key = api_for(fleet_dir, key, timeout=20)
    status, out = api.call("GET", "/api/unlock")
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node refused: %s" % ((out or {}).get("error") if isinstance(out, dict) else status))
    return out.get("groups") or [], out.get("pcs") or []


def unlock_group_api(fleet_dir, group, hours=None, key=None):
    """A VPN group's PCs and laptops Automatic for `hours` (0: until switched off); None: no longer. The group as it is then."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/unlock/group", dict({"group": group}, **({"stop": True} if hours is None else {"hours": hours})))
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node refused: %s" % ((out or {}).get("error") if isinstance(out, dict) else status))
    return out.get("group") or {}


def orders_api(fleet_dir, host=None, key=None):
    """The orders of the last hours, of one machine when `host` is given."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("GET", "/api/orders" + ("?host=" + host if host else ""))
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node did not say (%s)" % _said(status, out))
    return out.get("orders") or []


def netboot_api(fleet_dir, host, key=None):
    """A machine's reinstall over the network as the control node says it (GET /api/machines/NAME/netboot)."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("GET", "/api/machines/%s/netboot" % host)
    if status == 404 and isinstance(out, dict) and "machine" not in str(out.get("error") or ""):
        raise KiwiError("the control node is too old to say: %s" % _update_it())
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node did not say (%s)" % _said(status, out))
    return out


MOVE_PENDING = "control/move-pending.json"  # a move asked of the control node whose end is not known yet (no secret)
MOVE_CALL = 120         # seconds the request to move may take: the node waits 15 for a running task, then moves
MOVE_WAIT = 120         # seconds this computer asks how a move ended when its answer did not come
MOVE_EVERY = 3


def move_pending(fleet_dir):
    """The move this computer asked of the control node and whose end it does not know yet, or None."""
    try:
        p = json.loads(util.read_text(os.path.join(fleet_dir, MOVE_PENDING)))
    except (OSError, ValueError):
        return None
    return p if isinstance(p, dict) and p.get("id") and p.get("key") else None


def move_api(fleet_dir, fleet_name, password, recovery, key_password=None):
    """The store moved to combined keys on the control node, with this computer's way: it makes its
    new key here, and the node is given its public half, the network password, and the new recovery
    key's public half and copy key (never the recovery key itself). Both copies are made the same
    first; afterwards this one takes the node's. Until the node's answer is known both keys stay in
    this computer's keyring (the new one in place, the old one beside it) and the request is noted
    (MOVE_PENDING): an answer that does not come (a timeout, a node that failed on the way) is asked
    for by its id (settle_move) and decided only on the node's word. {"dropped": [computers that join again]}."""
    r = remote_of(fleet_dir)
    sid = r["store"]
    if (move_pending(fleet_dir) or {}).get("preparing"):
        with storemod.keyring_lock():
            if (move_pending(fleet_dir) or {}).get("preparing"):
                _not_moved(fleet_dir, sid)
    if move_pending(fleet_dir):
        raise util.NamedError("move-not-known", "a rekey asked before waits for the control node's answer: ask for it first")
    held = storemod.keyring_get(sid)
    if not held:
        raise KiwiError("the controller key is not in this controller's keyring: nothing changed")
    old = storemod.unwrap(held, key_password) if storemod.is_wrapped(held) else held
    push_api(fleet_dir, fleet_name, key=old)        # what waits here goes there first: one copy, both sides
    secret, public = storemod.keygen(True)
    kept = storemod.wrap(secret, key_password) if storemod.is_wrapped(held) else secret
    api, _key = api_for(fleet_dir, old)
    move_id = secrets.token_hex(16)
    with storemod.keyring_lock():       # another copy may be moving too: neither its old key nor its new one may be replaced
        if storemod.keyring_read(sid) != (held, True) or storemod.keyring_read(sid + storemod.BEFORE) != (None, True):
            raise KiwiError("the keyring changed or did not answer. Check this controller's keys and try again")
        if move_pending(fleet_dir):
            raise KiwiError("Another rekey is waiting for the control node")
        # No request can have left while the note says preparing. Even an interrupted first put can be undone locally.
        path = os.path.join(fleet_dir, MOVE_PENDING)
        note = dict(storemod.move_items(held, kept), id=move_id, key=public, time=int(time.time()), preparing=True)
        util.write_text(path, json.dumps(note) + "\n", 0o600)
        if not storemod.keyring_change(sid + storemod.BEFORE, None, held) or storemod.keyring_read(sid + storemod.BEFORE) != (held, True):
            _not_moved(fleet_dir, sid)
            raise KiwiError("the keyring did not keep the controller key (secret-tool): nothing changed")
        if not storemod.keyring_change(sid, held, kept) or storemod.keyring_read(sid) != (kept, True):
            _not_moved(fleet_dir, sid)
            raise KiwiError("no keyring took the new controller key (secret-tool): nothing changed")
        del note["preparing"]
        util.write_text(path, json.dumps(note) + "\n", 0o600)
    body = {"id": move_id, "password": password or "", "key": public, "recovery": storemod.public_of(recovery),
            "copy_key": storemod.copy_key_from(recovery)}
    try:
        status, out = api.call("POST", "/api/store/move", body, timeout=MOVE_CALL)
    except KiwiError:
        status, out = 0, {}             # sent, maybe: not known
    if status == 200:
        if not isinstance(out, dict):
            raise KiwiError("Cannot read the control node's answer. Keep the new recovery key and sync again")
        return _moved(fleet_dir, fleet_name, sid, secret, out.get("dropped"), recovery)
    if status in (400, 401, 403, 404, 405, 409):    # the node's no: nothing changed there
        _not_moved(fleet_dir, sid, move_id)
        _page_only(status, out, "move")
        said = out.get("error") if isinstance(out, dict) else None
        if status in (404, 405) and not said:
            said = "the control node is older than this kiwi-server: bring it up to date first. Nothing changed"
        raise KiwiError(said or "the control node refused (%d): nothing changed" % status)
    got = settle_move(fleet_dir, fleet_name, key=secret, old=old, recovery=recovery, api=api)
    if not got["moved"]:
        raise KiwiError(got["error"])
    return got


def _plain(value, sid, public=None):
    """A key as the keyring keeps it, ready for age: with its password (given, or the open store's copy
    of it when that copy is this very key, `public`'s), else None."""
    if not value or not storemod.is_wrapped(value):
        return value or None
    if storemod.Store.password_given is not None:
        try:
            return storemod.unwrap(value, storemod.Store.password_given)
        except KiwiError:
            return None
    try:
        cached = util.read_text(storemod._cached_key(sid)).strip()
    except OSError:
        return None
    try:
        return cached if public is None or storemod.public_of(cached) == public else None
    except KiwiError:
        return None


def _move_api(fleet_dir, keys):
    """The control node's API, logged in with one of this computer's keys (its new one, or the one of
    before: which one it still knows depends on the move), or None when it does not answer."""
    for key in keys:
        if not key:
            continue
        try:
            return api_for(fleet_dir, key)[0]
        except KiwiError:
            continue
    return None


def settle_move(fleet_dir, fleet_name, key=None, old=None, recovery=None, api=None, wait=None):
    """The end of a move asked before, from the control node: asked by its id, with this computer's
    token, until it says done (this computer keeps its new key and fetches the store) or failed or
    cancelled (it takes its old key back). `key`, `old`: the new key and the one of before, ready for
    age (else from the keyring). NamedError move-not-known when the node does not say within `wait`
    seconds: both keys stay, and asking again settles it (any sync does). {"moved", "dropped", "error"}."""
    p = move_pending(fleet_dir)
    if not p:
        return None
    r = remote_of(fleet_dir)
    sid = r["store"]
    if p.get("preparing"):
        with storemod.keyring_lock():
            if move_pending(fleet_dir) == p:
                _not_moved(fleet_dir, sid)
                return {"moved": False, "dropped": [], "error": "The rekey stopped before the request was sent. Try again"}
        return settle_move(fleet_dir, fleet_name, key, old, recovery, api, wait)
    key = key or _plain(storemod.keyring_get(sid), sid, p["key"])
    old = old or _plain(storemod.keyring_get(sid + storemod.BEFORE), sid)
    end = time.monotonic() + (MOVE_WAIT if wait is None else wait)
    while True:
        api = api or _move_api(fleet_dir, (key, old))
        status, out = 0, {}
        if api is not None:
            try:
                status, out = api.call("GET", "/api/store/move/" + p["id"])
                if status == 404:       # it does not know the id: it says from its store, or gives it up for good
                    status, out = api.call("POST", "/api/store/move/%s/cancel" % p["id"], {"key": p["key"]})
                if status == 401:       # the token from before the move is over: logged in again next time
                    api = None
            except KiwiError:
                status, out = 0, {}
        state = out.get("state") if status == 200 and isinstance(out, dict) else None
        if state == "done":
            _moved(fleet_dir, fleet_name, sid, key, out.get("dropped"), recovery)
            return {"moved": True, "dropped": [n for n in out.get("dropped") or [] if isinstance(n, str)], "error": ""}
        if state in ("failed", "cancelled"):
            _not_moved(fleet_dir, sid, p["id"])
            return {"moved": False, "dropped": [], "error": out.get("error") or "the control node did not rekey the secret store: nothing changed"}
        if time.monotonic() >= end:
            raise util.NamedError("move-not-known", "whether the control node rekeyed the secret store is not known yet: it has not "
                                  "said. Keep the new recovery key. This controller keeps its old controller key and its new one "
                                  "until the control node says; the next sync asks again")
        time.sleep(MOVE_EVERY)


def settle_pending(fleet_dir, fleet_name):
    """Before a sync: a move whose answer did not come is settled first (asked once). True when it moved
    (this copy is the node's then)."""
    if not move_pending(fleet_dir):
        return False
    got = settle_move(fleet_dir, fleet_name, wait=0)
    return bool(got and got["moved"])


def _moved(fleet_dir, fleet_name, sid, key, dropped, recovery=None):
    if dropped is not None and not isinstance(dropped, list):
        raise KiwiError("Cannot read the control node's answer. Keep the new recovery key and sync again")
    held, p = storemod.keyring_get(sid), move_pending(fleet_dir)
    if not storemod.held_pq(held) or key and p and storemod.public_of(key) != p["key"]:      # the new key is not where it should be: the old one stays beside it
        raise KiwiError("the control node rekeyed the secret store, but this controller's keyring does not hold its new controller key: "
                        "its controller key of before stays beside it. Join as controller again with a controller invite if this controller cannot sync")
    pending = os.path.join(fleet_dir, MOVE_PENDING)
    st = storemod.Store(fleet_dir)
    # the key of before and the note stay until the store here is the node's and opens with the new key: until then it opens with
    # the key of before alone, and the next sync settles it again (a review, 25 Dec 2026)
    if key:
        try:
            with one_sync(fleet_dir):
                st.recover_move()
                # The last pull may have finished, with only the keyring still to settle. Keep any later edits.
                try:
                    storemod.decrypt_file(key, st.file)
                except storemod.WrongKey:
                    here, _then = _stamp(fleet_dir)
                    if here and os.path.isfile(_local(fleet_dir, fleet_name, "fleet.yaml")) and here_digest(fleet_dir, fleet_name) != here:
                        util.warn("the network data here changed while the control node's answer was awaited: those changes give way to the "
                                  "control node's network data, which has the new keys")
                    trade_state(fleet_dir, _pull_api(fleet_dir, fleet_name, force=True, key=key)[1])
                    storemod.decrypt_file(key, st.file)
                with storemod.keyring_lock():
                    if p and move_pending(fleet_dir) == p:
                        storemod.finish_items(sid, p, installed=st.file)
                        os.remove(pending)
                if storemod.is_wrapped(held) and st.is_open():
                    storemod.remember_key(sid, key)         # the open store's copy of this computer's key: the new one
        except KiwiError as e:
            util.warn("the control node's secret store has hybrid keys now; this controller's network data follows with the next sync, "
                      "and it keeps its controller key of before until then (%s)" % e)
    else:                                           # its password is needed for the new key: the next sync with it settles it
        util.warn("the control node's secret store has hybrid keys now; this controller's network data follows with the next sync that has "
                  "the password of its new key, and it keeps its controller key of before until then")
    if recovery:
        try:
            storemod.decrypt_file(recovery, st.file)
        except KiwiError:
            util.warn("the secret store here does not open with the new recovery key yet: sync, then check again")
    return {"dropped": [n for n in dropped or [] if isinstance(n, str)]}


def _not_moved(fleet_dir, sid, move_id=None):
    """The node did not move: the key of before back in place, read back, and only then its copy and the
    note go. Else both stay, and the next sync tries again."""
    with storemod.keyring_lock():
        note = move_pending(fleet_dir)
        if note and (move_id is None or note["id"] == move_id):
            storemod.finish_items(sid, note, undo=True, installed=os.path.join(fleet_dir, storemod.FILE))
            os.remove(os.path.join(fleet_dir, MOVE_PENDING))


def store_api(fleet_dir, key=None):
    """{keys, old}: the control node's store, its kind and the files from before a move it still keeps."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("GET", "/api/store")
    if status != 200:
        raise KiwiError("the control node refused (%s)" % _said(status, out))
    return out


def delete_old_api(fleet_dir, key=None):
    """The store as it was before the move, deleted on the control node: the names it deleted."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/store/delete-old", {})
    if status in (404, 405):
        return []
    if status != 200:
        raise KiwiError("the control node refused (%s)" % _said(status, out))
    return [n for n in out.get("deleted") or [] if isinstance(n, str)]


def client_invite_api(fleet_dir, name, key=None, hours=None, link=False, code=False):
    """A computer's one-time join command, from the control node; `hours` it stays valid (a day).
    `code`: its join code, as the page and the app show it (for Kiwi Agent); `link`: the link."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/client/invite", dict({"name": name}, **({"hours": hours} if hours else {})))
    if status == 404:
        raise KiwiError("the control node is too old to make enrolment codes: %s" % _update_it())
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node refused: %s" % ((out or {}).get("error") if isinstance(out, dict) else status))
    if code:
        if not out.get("code"):
            raise KiwiError("the control node is too old to make enrolment codes: update it (its machine's page, Update)")
        return out["code"]
    return out.get("link") if link and out.get("link") else out["command"]


def client_script_api(fleet_dir, name, key=None):
    """The install script of a desktop that is enrolled from here (`kiwi-server desktop install`): an enrolment code of its own,
    used at once. It carries that code's one-time key: it goes to `sh` on the desktop's stdin and lies on no disk."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/client/invite", {"name": name})
    code = str((out or {}).get("code") or "").rsplit("/", 1)[-1] if isinstance(out, dict) else ""
    if status != 200 or not code:
        raise KiwiError("the control node refused: %s" % ((out or {}).get("error") if isinstance(out, dict) and out.get("error") else status))
    conn = api._connection()
    try:
        conn.request("GET", (api.u.path or "") + "/api/client/join/" + code, headers={"Host": api.u.netloc})
        r = conn.getresponse()
        script = r.read().decode("utf-8", "replace")
    except (OSError, ssl.SSLError) as e:
        raise util.NamedError("control-node-silent", "the control node at %s does not answer: %s" % (api.u.netloc, e))
    finally:
        conn.close()
    if r.status != 200:
        raise KiwiError("the control node refused: %s" % script.strip()[:200])
    return script


def clients_api(fleet_dir, key=None):
    """The network's clients and their last reports (docs/design/clients.md)."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("GET", "/api/clients")
    if status == 404:
        raise KiwiError("the control node is too old to know desktops: %s" % _update_it())
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node did not say (%s)" % _said(status, out))
    return out.get("clients") or []


def waiting_api(fleet_dir, key=None):
    """What the control node says waits ({changed, newer_release, asking}): the machines whose changes are not applied
    yet, and the ones a newer release has steps for, without those that keep themselves current (they fetch
    it by themselves). The one judge of a network with a control node: it applies, so it knows what it
    applied; a computer's own copy knows only what it applied itself (owner, 13 Dec 2026: the page said
    crumble-b waits, Kiwi Server on this computer said all is applied)."""
    api, _key = api_for(fleet_dir, key, timeout=15)
    status, out = api.call("GET", "/api/machines")
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node refused (%s)" % _said(status, out))
    said = out.get("waiting") or {k: out.get(k) or [] for k in ("changed", "newer_release")}    # (an older node: as listed)
    return dict({k: list(said.get(k) or []) for k in ("changed", "newer_release", "asking")}, groups_wait=out.get("groups_wait"), restored=out.get("restored"),
                release=out.get("release"), join_waiting={h["name"]: h["join_waiting"] for h in out.get("hosts") or [] if "join_waiting" in h})


def restored_api(fleet_dir, key=None, publish=False, remove=()):
    """The network backup the control node was restored from, while it waits to be published: {at, made, controllers}, or None.
    `publish`: it reaches the machines, and the controllers `remove` go first."""
    api, _key = api_for(fleet_dir, key)
    if publish:
        status, out = api.call("POST", "/api/restored/publish", {"remove": list(remove)})
    else:
        status, out = api.call("GET", "/api/machines")
    if status != 200 or not isinstance(out, dict):
        raise KiwiError("the control node refused (%s)" % _said(status, out))
    return out.get("published") if publish else out.get("restored")


def activity_api(fleet_dir, key=None):
    """The control node's Activity: {jobs, entries}."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("GET", "/api/activity")
    if status == 404:
        raise KiwiError("the control node is too old to show its audit log: %s" % _update_it())
    if status != 200:
        raise KiwiError("the control node refused (%s)" % _said(status, out))
    return out


AWAY = (0, 502, 503, 504)       # no answer, or its proxy answers for it: the control page is not up
PATIENCE = 300                  # seconds to wait for a control page that went away during a job


def erase_question(fleet_dir, name):
    """What the control node says a person has to read before a machine is erased (wipe.question). It asks the machines first."""
    status, out = api_for(fleet_dir, timeout=300)[0].call("GET", "/api/hosts/%s/erase" % urllib.parse.quote(name, safe=""))
    if status != 200:
        raise KiwiError(_said(status, out))
    return out


def run_api(fleet_dir, fleet_name, action, hosts=(), key=None, write=None, wait=1.0, again=True, module="", at="", bare=False, yes=False,
            confirmed=False, away="", after=""):
    """An action as a job on the control node, as the page's buttons start one: this copy goes there
    first (the node applies what it has), then the job's log comes here as it is written, and what
    the job changed comes back. True when the job ended well.

    The control page may go away while the job runs: an apply to its own machine restarts it, and
    its jobs live in memory. Then this waits for the page (PATIENCE) and, for an apply, runs the
    job once more (`again`): an apply that has nothing left to do ends at once. `bare`: the job alone, this copy neither goes nor comes (it hangs on nothing here)."""
    if not bare:
        push_api(fleet_dir, fleet_name, key=key)
    api, _key = api_for(fleet_dir, key)
    job = {"action": action, "hosts": list(hosts)}
    if after:
        job["after"] = after
    if confirmed:
        job["confirmed"] = True
    if module:
        job["module"] = module          # the part (move, switch), the container (service), the ring
    if at:
        job["at"] = at
    elif action == "setup" and len(hosts) == 1:
        # A plain next may be the first install. Ask about the media on the control node after the push.
        # Take only the answer from Install at …, never its request to install again.
        status, info = api.call("GET", "/api/steps?machine=" + urllib.parse.quote(hosts[0]))
        if status != 200:
            raise KiwiError(info.get("error") or "Cannot check the next step on the control node.")
        for step in info.get("steps") or []:
            choices = step.get("actions") or []
            # A machine already set up has only its Rebuild card here. A Set up beside Install
            # and Connect to VPN both say explicitly that nothing is installed.
            if step.get("rebuild") or any((c.get("job") or {}).get("only") for c in choices):
                job["only"] = True
                break
            for choice in choices:
                answer = (choice.get("job") or {}).get("confirmed")
                if answer:
                    question = choice["confirm"]
                    if yes:
                        util.say(question)
                    elif not sys.stdin.isatty():
                        raise KiwiError(question + " Run this in a terminal or with --yes.")
                    else:
                        from . import install
                        if not install.ask(question, hosts[0]):
                            return False
                    job["confirmed"] = answer
    status, out = api.call("POST", "/api/jobs", job)
    if status in (404, 405):
        raise KiwiError("the control node is too old to run a job for a controller: %s" % _update_it())
    if status != 200 or not out.get("job"):
        raise KiwiError("the control node refused: %s" % (out.get("error") or status))
    first = jid = out["job"]
    util.say("on the control node, as job %s" % jid)
    if action == "update" and not hosts:
        jid, api = handed_over(fleet_dir, jid, api, key=key, write=write, wait=wait)
        if jid is None:
            return False
    state = follow_job(fleet_dir, jid, api, key=key, write=write, wait=wait, gone=away)
    if state in (None, "restarted") and jid != first:
        # A late restart cuts the fallback. The newer release starts its replacement from the same hand-over.
        jid, api = handed_over(fleet_dir, first, api, key=key, write=write, wait=wait, replaced=jid)
        state = follow_job(fleet_dir, jid, api, key=key, write=write, wait=wait)
    if state in (None, "restarted"):
        if action == "apply" and again and not module and not after:      # (with a person's answer: that was for one apply)
            util.say("the control page is back; job %s ended with it. Running it once more: an apply that "
                     "has nothing left to do ends at once" % jid)
            return run_api(fleet_dir, fleet_name, action, hosts, key=key, write=write, wait=wait, again=False,
                           module=module, at=at)
        raise KiwiError("the control page restarted while job %s ran, and the job ended with it. Run it again." % jid)
    if not bare:
        try:                                    # host keys it learned, what it wrote: here too
            pull_api(fleet_dir, fleet_name, key=key)
        except KiwiError as e:
            util.warn("the job's changes did not come back here yet: %s (%s)" % (e, util.do("Sync now", "kiwi-server control pull")))
    if state == 75:
        from . import renew
        raise renew.ImagesWaiting(jid)
    return state == "ok"


def media_api(fleet_dir, fleet_name, host, folder, key=None):
    """A machine's install media, made by the control node and fetched here into `folder`: (path, size). For a computer
    without the programs that make them (a Flatpak, a fresh one): the node has them."""
    if not run_api(fleet_dir, fleet_name, "build", [host], key):
        raise KiwiError("the control node could not make the install media of %s: its log above says why" % host)
    api, _key = api_for(fleet_dir, key)
    path = "/api/machines/%s/media" % urllib.parse.quote(host)
    status, info = api.call("GET", path + "?info=1", timeout=180)       # (it takes the SHA-256 of 1 GB for this answer)
    if status != 200 or info.get("state") != "ready" or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.(iso|img|img\.xz)", info.get("file") or ""):
        raise KiwiError("the control node has no install media of %s now: %s" % (host, info.get("error") or info.get("state") or status))
    dest, said = os.path.join(folder, host, info["file"]), [0]

    def progress(got, size):
        if size and got * 10 // size > said[0]:
            said[0] = got * 10 // size
            util.say("%s: fetched %d of %d MB" % (host, got >> 20, size >> 20))
    keep = mediaexpiry.setting(os.path.join(fleet_dir, fleet_name))
    image = dest.endswith((".img", ".img.xz"))
    sha = info.get("build_sha256")
    if image and (not sha or info.get("sha256") != sha):
        raise KiwiError("The image does not match its build's SHA-256. Build it again")
    if not image:
        # The info and download are separate requests. An intervening build must not give an ISO
        # somebody else's id, disk settings or permission to upload the role's secrets.
        with util.dir_lock(folder, ".build-" + host):
            tmp = util.tmp_name(dest)
            try:
                size = api.fetch(path, tmp, progress)
                if util.sha256_file(tmp) != info.get("sha256"):
                    raise KiwiError("The install media changed during the download. Fetch them again.")
                rec, mid = info.get("install", {}), info.get("media_id")
                if not isinstance(rec, dict) or rec and (rec.get("sha256") != info["sha256"] or rec.get("id") != mid or rec.get("name") != host):
                    raise KiwiError("These install media do not match their build. Make them again.")
                for end in (".id", ".install", ".bare"):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(dest + end)
                util.settle(tmp, dest)
                if mid:
                    util.write_text(dest + ".id", mid + "\n")
                if rec:
                    from . import install
                    install.keep(dest, rec)
                    if rec.get("bare") is True:
                        util.write_text(dest + ".bare", "this ISO carries no role and none of its secrets\n")
                mediaexpiry.record(folder, host, dest, [dest + end for end in (".id", ".install", ".bare")], info.get("made"), keep)
                return dest, size
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp)
    with util.dir_lock(folder, ".build-" + host):
        size = api.fetch(path, dest, progress)
        if util.sha256_file(dest) != sha:
            os.unlink(dest)
            raise KiwiError("The image does not match the SHA-256 the control node gave")
        util.write_text(dest + ".sha256", sha + "\n", 0o600)
        mediaexpiry.record(folder, host, dest, [dest + ".sha256"], info.get("made"), keep)
    return dest, size


def handed_over(fleet_dir, jid, api, key=None, write=None, wait=1.0, replaced=None):
    """Update network when a newer release is out: the control node takes it first, as job `self-update`, and starts
    the network's update by itself once it runs the newer release (control.py start, selfupdate.py). (the job to
    follow, the API to ask): `jid` itself when it is the update, else the update its own update handed over, followed
    here too; (None, api) when its own update did not go through."""
    from . import selfupdate
    # The page can be away already at the first question. Until it answers we do not know which job we have.
    first, end = not replaced, time.monotonic() + PATIENCE
    while time.monotonic() < end:
        try:
            status, out = api.call("GET", "/api/jobs/%s" % jid if first else "/api/jobs")
            if status == 401:                   # its restart ended the token
                api, _key = api_for(fleet_dir, key)
        except KiwiError:
            status, out = 0, {}
        out = out if isinstance(out, dict) else {}
        if status == 200 and first:
            if out.get("action") == "update":
                return jid, api
            if out.get("action") != "self-update":
                raise KiwiError("job %s is not an update" % jid)
            util.say("the control node takes its newer release first; the network's update follows when it is back")
            if follow_job(fleet_dir, jid, api, key=key, write=write, wait=wait) in ("failed", "stopped"):
                return None, api
            util.say("waiting for the control node to start the network's update")
            first, end = False, time.monotonic() + selfupdate.FALLBACK + PATIENCE
            continue
        if status == 200:
            for j in out.get("jobs") or []:
                if j.get("action") == "update" and j.get("self_job") == jid and j.get("id") and j["id"] != replaced:
                    util.say("the network's update, as job %s" % j["id"])
                    return j["id"], api
        time.sleep(max(wait, 5.0) if wait else 0)
    if replaced:
        raise KiwiError("The control page restarted during job %s. No new job for this update appeared. Check Activity." % replaced)
    if first:
        raise KiwiError("the control node did not say which update job %s runs" % jid)
    raise KiwiError("the control node updated itself, and the network's update did not start within %d minutes: its "
                    "Activity says why%s" % ((selfupdate.FALLBACK + PATIENCE) // 60, util.do("", " (kiwi-server control activity)")))


def follow_job(fleet_dir, jid, api=None, key=None, write=None, wait=1.0, gone=""):
    """A job on the control node followed here: its log as it is written (`write`, stdout by default), through a
    restart of the control page (waited for, PATIENCE). Its state at its end, or 75 for an unfinished update; None when
    the page came back without it (older nodes kept jobs in memory). `gone`: what this job itself may have
    taken from this computer, said when the page stays away."""
    def say(text):
        sys.stdout.write(text)
        sys.stdout.flush()
    write = write or say
    if api is None:
        api, _key = api_for(fleet_dir, key)
    offset, state, away, waits, login = 0, "waiting", None, None, None
    while True:
        try:
            status, out = api.call("GET", "/api/jobs/%s/log?offset=%d" % (jid, offset))
        except KiwiError:
            status, out = 0, {}
        if status in AWAY:                      # the page restarts (an apply to its own machine does that)
            if away is None:
                away = time.monotonic()
                util.say("the control page is away (an apply to its own machine restarts it): waiting for it")
            if time.monotonic() - away > PATIENCE:
                if gone:
                    raise KiwiError("no answer from the control node for %d minutes. Job %s goes on there. %s" % (PATIENCE // 60, jid, gone))
                raise KiwiError("the control node did not come back within %d minutes, and job %s with it. "
                                "Look at the machine it runs on%s, then run this again."
                                % (PATIENCE // 60, jid, util.do("", " (kiwi-server status)")))
            time.sleep(max(wait, 2.0) if wait else 0)
            continue
        if status == 401:                       # a long job outlives the token, and a restart ends it: log in again
            if login is None:
                login = time.monotonic()
            elif time.monotonic() - login >= PATIENCE:
                raise KiwiError("could not log in again to follow job %s" % jid)
            else:
                time.sleep(max(wait, 2.0) if wait else 0)
            try:
                api, _key = api_for(fleet_dir, key)
            except KiwiError:
                if away is None:
                    raise
                time.sleep(max(wait, 2.0) if wait else 0)
            continue
        if status == 404 and away is not None:
            return None
        if status != 200:
            raise KiwiError("the control node lost job %s (%d)" % (jid, status))
        away = login = None
        if out.get("waits") and out["waits"] != waits:     # why it waits, each time that changes (install media: for the masters)
            util.say(out["waits"] if out["waits"].endswith(".") else "job %s waits: %s" % (jid, out["waits"]))
        waits = out.get("waits")
        if out.get("text"):
            write(out["text"])
        offset, state = out.get("offset", offset), out.get("state") or state
        if state in ("ok", "failed", "stopped", "restarted") and not out.get("text"):
            return 75 if state == "stopped" and out.get("rc") == 75 else state
        time.sleep(wait)


def on_node(fleet_dir, fleet_name, call, said=None, push=True, key=None):
    """A change a command on a computer makes on the control node (its data as the truth, step 2): this copy goes there
    first (`push`; as before a job, so the node works from what this computer has), `call()` makes the change there,
    `said(what it returned)` tells it (before the pull: what the node made, a join code, is out even when the pull
    fails), then this copy follows (pull_after: a failed pull is a warning). What `call` returned."""
    if push:
        push_api(fleet_dir, fleet_name, key=key)
    out = call()
    if said:
        said(out)
    sys.stdout.flush()
    pull_after(fleet_dir, fleet_name, key=key)
    return out


def pull_after(fleet_dir, fleet_name, key=None, tries=1, pause=2.0):
    """This copy follows a change the control node made for it (an add, a removal, a rule). A pull that fails is
    said, not an error: the node has the change already, and the next sync brings it. `tries`: so many, `pause` seconds
    more before each next one. True when it came."""
    for n in range(1, max(1, tries) + 1):
        try:
            pull_api(fleet_dir, fleet_name, key=key)
            return True
        except KiwiError as e:
            if n < tries:
                time.sleep(pause * n)
                continue
            util.warn("the control node has the change; it did not come back here yet: %s (%s)"
                      % (e, util.do("Sync now", "kiwi-server control pull")))
    return False


def one_sync(fleet_dir):
    """One sync of this copy at a time: the app's timer and its live watch started two at once, both
    wrote the same temporary file, and one read the other's half ("that key does not open
    .pull.age", 21 Nov 2026). Waits for the other; the same thread may take it again (a pull that
    becomes a push)."""
    return util.dir_lock(os.path.join(fleet_dir, "control"))


def trade_state(fleet_dir, api):
    """What the network remembers (fleetstate.py): the changes made here go to the control node,
    and its whole state comes back as this copy's. A control node older than this release has no
    such call: then this copy keeps its own, as before."""
    def send(steps):
        try:
            status, out = api.call("POST", "/api/v1/state", {"steps": steps})
        except KiwiError:
            return None
        ok = status == 200 and isinstance(out, dict) and isinstance(out.get("state"), dict)
        return out["state"] if ok else None
    steps = fleetstate.outbox(fleet_dir)
    first = []
    if not fleetstate.handed(fleet_dir):
        theirs = send([])
        if theirs is None:
            return False
        first = fleetstate.hand_over(fleet_dir, theirs)
    state = send(first + steps)
    if state is None:
        return False
    fleetstate.take(fleet_dir, state, len(steps))
    fleetstate.mark_handed(fleet_dir)
    return True


def recovery_api(fleet_dir, fleet_name, password, recovery, key=None):
    """A new recovery key through the control node: it gets the public half, the copy key and the network password, never the
    recovery key itself. Then this copy takes the node's. NamedError "recovery-not-sent": both keys are to be kept for now."""
    not_on_page(fleet_dir, "recovery")
    api, key = api_for(fleet_dir, key)
    try:
        status, out = api.call("POST", "/api/store/recovery", {"password": password or "", "recovery": storemod.public_of(recovery),
                                                                "copy_key": storemod.copy_key_from(recovery)})
    except (KiwiError, OSError) as e:       # (it may have the new one: only its answer is missing)
        raise util.NamedError("recovery-not-sent", "keep both recovery keys: the control node did not say whether it took the new one (%s)" % e)
    _page_only(status, out, "recovery")
    if status != 200 and out.get("both"):
        raise util.NamedError("recovery-not-sent", str(out.get("error") or "keep both recovery keys"))
    if status != 200 and (status not in (400, 401, 403, 409, 423) or not out.get("error")):     # (a proxy's word, or a crash: not
        raise util.NamedError("recovery-not-sent", "keep both recovery keys: the control node did not say whether it took the "  # what became
                              "new one (%d)" % status)                                                                         # of it)
    if status != 200:
        raise KiwiError("%s: the old recovery key is still the one" % _said(status, out))
    if not (isinstance(out, dict) and out.get("changed") is True):      # (a 200 that is not the node's yes: a portal, a proxy)
        raise util.NamedError("recovery-not-sent", "keep both recovery keys: the control node did not say that it took the new one")
    try:
        pull_api(fleet_dir, fleet_name, key=key)
        storemod.decrypt_file(recovery, storemod.Store(fleet_dir).file)
    except (KiwiError, OSError) as e:
        raise util.NamedError("recovery-not-sent", "keep both recovery keys: the control node opens with the new one, and the secret store of this "
                              "controller still opens with the old one, until a sync with it has gone through (%s)" % e)


def emergency_api(fleet_dir, what="", ident="", key=None):
    """The emergency logins nobody confirmed (emergencylogin.py), after `what` was said to one: mine, not-mine or dismiss."""
    api, _key = api_for(fleet_dir, key)
    status, out = api.call("POST", "/api/emergency-logins/%s/%s" % (urllib.parse.quote(ident, safe=""), what), {}) if what \
        else api.call("GET", "/api/emergency-logins")
    if status != 200 or not isinstance(out.get("logins"), list):
        raise KiwiError(out.get("error") or "the control node did not say it (%d)" % status)
    return out["logins"]


def login_shown(fleet_dir, host, key, timeout=10):
    """Tells the control node that a login's password is shown at this controller: it answers with it, and its audit log says
    who was shown which. The answer is not used: what is shown is this copy's own."""
    api, _key = api_for(fleet_dir, timeout=timeout)
    status, out = api.call("GET", "/api/machines/%s/logins/%s" % (urllib.parse.quote(host, safe=""), urllib.parse.quote(key, safe="")))
    if status != 200:
        raise KiwiError(out.get("error") or "the control node did not note it (%d)" % status)


def joins_api(fleet_dir, what="", name="", fingerprint="", key=None):
    """The devices that wait for a yes, joined by a login lately, or are stopped (joinlogin.py): {waiting, joined, stopped}, after
    `what` was said to one: allow, refuse, not-me, or again (of an account)."""
    api, _key = api_for(fleet_dir, key)
    if what:
        where, body = {"allow": ("waiting", {"allow": True, "fingerprint": fingerprint}), "refuse": ("waiting", {"allow": False, "fingerprint": fingerprint}),
                       "not-me": ("joined", {"mine": False}), "again": ("stopped", {"allow": True})}[what]
        status, out = api.call("POST", "/api/controllers/%s/%s" % (where, urllib.parse.quote(name, safe="")), body)
        if status != 200:
            raise KiwiError(out.get("error") or "the control node did not take it (%d)" % status)
    status, out = api.call("GET", "/api/controllers/waiting")
    if status != 200 or not isinstance(out.get("waiting"), list):
        raise KiwiError(out.get("error") or "the control node did not say it (%d)" % status)
    return {k: out.get(k) or [] for k in ("waiting", "joined", "stopped", "odd") if k != "odd" or out.get(k)}


def reset_api(api, what="", body=None, key=None):
    """The credential reset (credreset.py) as the control node has it, after `what`: ask, confirm, stop or finish. `key`: this
    controller's own secret key, sent only when the store is closed there: it opens it for this one step."""
    status, out = api.call("POST", "/api/credential-reset/" + what, body or {}) if what else api.call("GET", "/api/credential-reset")
    if status == 404 and what != "finish" and "state" not in out:
        raise KiwiError("the control node is older than this kiwi-server: bring it up to date first")
    if status != 200 and out.get("closed") and key:
        at = getattr(api, "u", None)
        if at is not None and at.scheme != "https" and at.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise KiwiError("the secret store is closed there, and this controller reaches the control node without TLS: its key is not sent")
        return reset_api(api, what, dict(body or {}, key=key))
    if status != 200 and (status not in (400, 401, 403, 409, 423) or not out.get("error")):      # (a proxy's word, or a crash: not
        raise util.NamedError("control-node-silent", "the control node did not say it (%d)" % status)      # what became of it)
    if status != 200:
        raise util.NamedError("reset-closed" if out.get("closed") else "swap-begun" if out.get("begun") else "reset-refused", out["error"])
    return out


KEEP_BOTH = "keep the new recovery key and password: "


def reset_finish(fleet_dir, fleet_name, api, key, password, recovery, asked=0):
    """The new network password and the public half of the new recovery key to the control node. Then this copy takes the
    node's. `asked`: when it was asked for, which tells this reset from an earlier one."""
    body = {"password": password, "recovery": storemod.public_of(recovery), "copy_key": storemod.copy_key_from(recovery)}
    try:
        reset_api(api, "finish", body, key)
    except util.NamedError as e:
        if util.error_name(e) == "swap-begun":
            raise util.NamedError("recovery-not-sent", KEEP_BOTH + "they count from now on. %s" % e)
        if util.error_name(e) != "control-node-silent":
            raise
        # the answer is lost, not what was done: how it ended is asked
        try:
            now = reset_api(api)
            for _ in range(6):          # (the step may still wait there for a job to end: Control.MOVE_WAIT)
                if now.get("state") != "ready" or now.get("begun"):
                    break
                time.sleep(5)
                now = reset_api(api)
        except (KiwiError, OSError):
            raise util.NamedError("recovery-not-sent", KEEP_BOTH + "the control node did not say whether it took them (%s)" % e)
        if now.get("begun"):
            raise util.NamedError("recovery-not-sent", KEEP_BOTH + "they count from now on, and the control node's disk failed in the last step")
        last = now.get("last") or {}
        if last.get("how") != "done" or last.get("asked") != asked:
            if now.get("state") == "ready":         # (refused, or still under way there)
                raise util.NamedError("recovery-not-sent", KEEP_BOTH + "both may be new already. Look at the credential reset again in "
                                      "some minutes: while it is still ready, it can be finished again")
            raise KiwiError("the control node did not take them (%s): nothing changed" % e)
    try:
        pull_api(fleet_dir, fleet_name, key=key)
    except (KiwiError, OSError) as e:
        raise util.NamedError("recovery-not-sent", "the new network password and recovery key are in place. The network data of this "
                              "controller is not in sync yet (%s)" % e)


def push_api(fleet_dir, fleet_name, force=False, key=None, keep=None, spare=None, take_keys=False):
    """`take_keys`: the control node's network password, recovery key and emergency key in place of this copy's (OTHER_KEYS). `spare` (a dict): the control node answers once its spare has this too, SPARE_KNOWS seconds later at most, and what it says
    of it is in there: {machine, why}, `why` it has it not; {} without a spare."""
    fleetstate.outbox(fleet_dir)       # before even the network data can be replaced
    if settle_pending(fleet_dir, fleet_name):
        return 0
    with one_sync(fleet_dir):
        n, api = _push_api(fleet_dir, fleet_name, force, key, keep, spare=spare, take_keys=take_keys)
        trade_state(fleet_dir, api)
        return n


def _revision(api, then):
    """(the control node's revision, whether its data is from before this controller's last sync with it, `then`)."""
    status, out = api.call("GET", "/api/fleet/revision" + ("?since=" + then if then else ""))
    if status != 200:
        raise KiwiError("the control node refused (%s)" % _said(status, out))
    there = _revision_in(out)
    return there, bool(then) and there != then and not out.get("known")


# a push the control node refuses for a key of the store that only it changes (Control._push_checked): this controller can take its key
OTHER_KEYS = ("push-control-key", "push-recovery-key", "push-emergency-key")


def _own_keys(listed):
    return {n: k for n, k in storemod.list_ways(listed) if n in storemod.OWN_WAYS}


SPARE_KNOWS = 180       # seconds for a push that waits for the spare control node (Control.spare_first takes 60)


def _push_api(fleet_dir, fleet_name, force=False, key=None, keep=None, api=None, spare=None, take_keys=False):
    st, key = _store_and_key(fleet_dir, key)
    if api:
        _key = key
    else:
        api, _key = api_for(fleet_dir, key)
    _here, then = _stamp(fleet_dir)
    there, back = _revision(api, then)
    if there and there == then and _here and not force and here_digest(fleet_dir, fleet_name) == _here:
        _end_cut(fleet_dir, fleet_name, st, _key)
        return 0, api       # nothing new on either side: nothing to send (a push made a new revision for nothing)
    if there and (take_keys or there != then and not force):
        # another controller, an apply there, or only a host key it learned: the two copies
        # become one here, file by file, and that one goes there. `take_keys`: also when only its own keys of the store are others here
        status, out = api.call("GET", "/api/fleet")
        if status != 200:
            raise KiwiError("the control node refused (%s)" % _said(status, out))
        got = _api_files(out)
        there = out["revision"]
        listed = got.get("secrets.recipients", b"").decode("utf-8", "replace")
        if take_keys and {storemod.is_pq(k) for _n, k in storemod.list_ways(listed)} != {storemod.is_pq(k) for _n, k in st.ways()}:
            raise KiwiError("the control node's secret store has another kind of keys (classic or hybrid) than this controller's, so its keys alone "
                            "are not enough. Take its whole copy, without what only this controller changed: %s"
                            % util.do("Join as controller…", "kiwi-server control pull %s --force" % fleet_name))
        if there != then or _own_keys(listed) != _own_keys(util.read_text(st.recipients)):
            _reconcile(fleet_dir, fleet_name, st, got, _key, "the control node's network data", keep, back=back, its_keys=take_keys)
    here = here_digest(fleet_dir, fleet_name)       # (as in push)
    blobs = _blobs(fleet_dir, fleet_name, st)
    status, out = api.call("PUT", "/api/fleet", dict({"base": there, "since": then, "files": {
        n: base64.b64encode(b).decode() for n, b in blobs.items()}}, **({"spare": True} if spare is not None else {})),
        **({"timeout": SPARE_KNOWS} if spare is not None else {}))
    if status == 409:
        raise KiwiError(CHANGED_NOW % util.do("Sync now", "kiwi-server control push"))
    if status == 423 and out.get("closed"):
        raise util.NamedError("push-closed", out["error"])
    if status == 400 and out.get("why") in OTHER_KEYS:
        raise util.NamedError(str(out["why"]), "%s. This controller takes the control node's keys, and its other changes stay, with: "
                                          "kiwi-server control push %s --take-keys%s" % (out["error"], fleet_name, " --keep " + keep if keep else ""),
                              page="%s. This controller can take the control node's keys, and its other changes stay" % out["error"])
    if status != 200:
        raise KiwiError("the control node did not take the push (%s)" % _said(status, out))
    revision = _revision_in(out)
    if spare is not None:
        if out.get("spare") and not isinstance(out["spare"], dict):
            raise KiwiError("Cannot read the control node's answer about its spare")
        spare.update(out.get("spare") or {})
    _set_stamp(fleet_dir, here, revision)
    _save_base(fleet_dir, fleet_name, st, _key)
    return len(blobs), api


def follow_ca(fleet_dir):
    """The CA this controller checks the control node with (control/ca.pem), as the network data has it now:
    after a rotation of the CA, both while it is under way, then the new one (docs/design/rotate-ca-vpn.md).
    Only from an open store: what it decrypted is the network's own."""
    mine = os.path.join(fleet_dir, CA)
    data = os.path.join(os.path.realpath(os.path.join(fleet_dir, "secrets")), "ca", "kiwiCA.pem")
    if not (os.path.isfile(mine) and os.path.isfile(data)):
        return False
    now = util.read_text(data)
    if "-----BEGIN CERTIFICATE-----" not in now or util.read_text(mine) == now:
        return False
    util.write_text(mine, now, 0o644)
    return True


def pull_api(fleet_dir, fleet_name, force=False, key=None, keep=None):
    fleetstate.outbox(fleet_dir)
    if settle_pending(fleet_dir, fleet_name):
        return 0                    # the node moved the keys: this copy is its copy now
    with one_sync(fleet_dir):
        n, api = _pull_api(fleet_dir, fleet_name, force, key, keep)
        trade_state(fleet_dir, api)
        try:
            follow_ca(fleet_dir)
        except OSError:
            pass
        return n


def _pull_api(fleet_dir, fleet_name, force=False, key=None, keep=None):
    st = storemod.Store(fleet_dir)
    st.recover_move()
    here, then = _stamp(fleet_dir)
    changed_here = False
    if st.exists():
        st.sync()
        changed_here = here_digest(fleet_dir, fleet_name) != here and not force     # (no last sync: nothing says it is not)
    api, key = api_for(fleet_dir, key)
    if st.exists() and then and not force:
        # the revision first: the whole fleet only when there is something new there (the app
        # pulls whenever the control node says something changed)
        there, back = _revision(api, then)
        if there == then:
            _end_cut(fleet_dir, fleet_name, st, key)
            return (None if changed_here else 0), api
        changed_here = changed_here or back         # (it lacks what this controller had from it: the two become one)
    status, out = api.call("GET", "/api/fleet")
    if status == 403 and isinstance(out, dict) and out.get("error") == "role":
        raise util.NamedError("not-an-admin", "the network's data is an admin's: this controller's person has another role, or none is set "
                                      "(control page, Controllers). Nothing changed here")
    if status != 200:
        raise KiwiError("the control node holds no network data, or refused (%s)" % _said(status, out))
    got = _api_files(out)
    if out["revision"] == then and st.exists():
        _end_cut(fleet_dir, fleet_name, st, key)
        if changed_here:
            return None, api    # nothing new there, only here: the push sends it (None: this copy is newer)
        return 0, api
    if changed_here or not force and (_older_list(st, got) or _written(fleet_dir, fleet_name, st)):      # both changed: push_api makes one copy of the two and sends it
        return _push_api(fleet_dir, fleet_name, key=key, keep=keep, api=api)
    n, put = _take(fleet_dir, fleet_name, st, got, key, force=force)
    _set_stamp(fleet_dir, put, out["revision"])
    _save_base(fleet_dir, fleet_name, st, key)
    return n, api


# ---- a synced folder (Nextcloud, Syncthing, a stick): design/controllers.md, step 2 ---------
# The same encrypted files in a folder that something else carries between computers: for a
# fleet without a control node, or beside one. Whoever runs the syncing sees fleet.yaml.age and
# secrets.age, never a secret; they can delete it or put back an older copy, not read it. A controller
# that is removed loses its access to the folder too, where that is given (FOLDER_TOO).
# A manifest, written last, says which files belong together: a folder caught in the middle of
# syncing is refused, not half taken. It is signed with the keys in secrets/folder-keys.json, and a controller
# takes what a signature it can check stands for (_from_folder; docs/design/signed-folder.md). A computer asks to join by
# leaving its public key in requests/; a computer that can open the store accepts or denies it.
FOLDER = "control/folder"           # the synced folder this copy keeps in step with
FOLDER_HAD = "control/folder-revisions"         # the revisions of it that this controller had: took, merged or saved
FOLDER_SAVING = "control/folder-saving"         # there while this controller saves into it (the manifest goes first and comes last): what its
#                                                 manifest will say it had before
FOLDER_CAME = "control/folder-came.age"         # what came here through it (merge.came), encrypted as the last sync's base is
SAVING_MOST = 3600                  # seconds: files without a manifest that are older are those of a save that was cut off
FOLDER_STAMP = "control/synced-folder"          # the last sync (_set_stamp), and the revisions the folder had before it
MANIFEST = "kiwi-fleet.json"
REQUESTS = "requests"


# said where a controller is removed, in a network that keeps such a folder
FOLDER_TOO = "The network is shared through %s too: take away its access to that folder"


def folder_too(fleet_dir):
    folder = folder_of(fleet_dir)
    return FOLDER_TOO % folder if folder else ""


def folder_of(fleet_dir):
    p = os.path.join(fleet_dir, FOLDER)
    return util.read_text(p).strip() if os.path.isfile(p) else None


def _remember_folder(fleet_dir, folder):
    os.makedirs(os.path.join(fleet_dir, "control"), mode=0o700, exist_ok=True)
    util.write_text(os.path.join(fleet_dir, FOLDER), os.path.abspath(folder) + "\n", 0o600)


def _stays_so():
    """The way on with a folder that never becomes complete: two controllers saved at the same moment, say."""
    return "Where it stays so: %s" % util.do("Sync now puts this controller's data there", "kiwi-server control push --force puts this controller's data there")


def _in_folder(folder):
    """(its manifest, {name: bytes}, their revision) of the folder, read once; ({}, {}, "") when it holds no network data. KiwiError
    when its files do not match its manifest: still syncing, or changed by hand."""
    path = os.path.join(folder, MANIFEST)
    if not os.path.isfile(path):
        return {}, {}, ""
    try:
        manifest = json.loads(util.read_text(path))
        files = dict(manifest["files"])
    except (ValueError, KeyError, TypeError):
        raise util.NamedError("folder-not-complete", "%s is not readable: is the folder still syncing? %s" % (path, _stays_so()))
    got = _folder_files(folder)
    for name in list(files) + list(got):
        if name not in got or files.get(name) != hashlib.sha256(got[name]).hexdigest():
            raise util.NamedError("folder-not-complete", "the folder %s is not complete yet (%s differs from its list): wait until it has "
                                  "finished syncing, then try again. %s" % (folder, name, _stays_so()))
    return manifest, got, blobs_digest(got)


def folder_state(folder):
    """The revision of the network data in the folder, "" when it holds none (_in_folder)."""
    return _in_folder(folder)[2]


def _folder_had(fleet_dir):
    """The revisions of the folder that this controller had itself (FOLDER_HAD), the newest last."""
    p = os.path.join(fleet_dir, FOLDER_HAD)
    return util.read_text(p).split() if os.path.isfile(p) else []


def _note_had(fleet_dir, *revisions):
    util.write_text(os.path.join(fleet_dir, FOLDER_HAD), "".join(x + "\n" for x in _with(_folder_had(fleet_dir), *revisions)), 0o600)


def _folder_before(fleet_dir):
    """The revisions the folder had before the one of this controller's last sync."""
    p = os.path.join(fleet_dir, FOLDER_STAMP)
    return util.read_text(p).split()[2:] if os.path.isfile(p) else []


def _signature(key, manifest):
    body = json.dumps({k: v for k, v in manifest.items() if k not in ("signed", "copy")}, sort_keys=True).encode()
    return hmac.new(str(key).encode(), b"kiwi-server synced folder 1\0" + body, hashlib.sha256).hexdigest()


def _signs(key, manifest, signature):
    return bool(key) and hmac.compare_digest(_signature(key, manifest).encode(), str(signature or "").encode(errors="replace"))


def _keys_in(tree):
    """({ID: key} that sign the folder, the key that signs network backups) of a store, given as {path: bytes}."""
    from . import merge
    copy = tree.get("secrets/" + storemod.COPY_KEY, b"")
    return {n: x["key"] for n, x in storemod.folder_keys_in(tree.get(merge.FOLDER_KEYS)).items()}, copy.decode(errors="replace").strip()


def _signing_keys(fleet_dir, st, key, first=False):
    """_keys_in this controller's store; a closed one is opened in memory with `key`. `first`: to save with them, so one is made
    when there is none, or when somebody left the list of keys since the newest."""
    from . import merge
    with st.alone(read=not first):
        if st.is_open():
            if first:
                st._folder_keys(st._tree(), util.read_text(st.recipients), first)
            tree = merge.read_tree(st._tree())
            if first:
                st.sync()
            return _keys_in({"secrets/" + n: d for n, d in tree.items()})
        key = key or storemod.keyring_key(st.store_id())
        if not key:
            raise util.NamedError("store-locked", "the secret store is closed, and this controller's key is not in the keyring: %s" % util.do(
                "Open it first", "kiwi-server secrets open first"))
        if not first:
            # Just the two regular files. No plaintext on disk and no writable folder, even for a temporary file.
            data = storemod.decrypt_file(key, st.file)
            try:
                with tarfile.open(fileobj=io.BytesIO(data)) as tar:
                    return _keys_in({"secrets/" + m.name: tar.extractfile(m).read() for m in tar
                                     if m.isreg() and m.name in (storemod.FOLDER_KEYS, storemod.COPY_KEY)})
            except (tarfile.TarError, EOFError, OSError):
                raise KiwiError("Cannot read the files in the secret store")
        tree = merge.store_tree(util.read_bytes(st.file), key)
        new = first and storemod.folder_keys(tree.get(merge.FOLDER_KEYS), util.read_text(st.recipients), first)
        if new:
            tree[merge.FOLDER_KEYS] = new
            merge.put_tree(fleet_dir, "", (), tree, st=st)
        return _keys_in(tree)


def _before(manifest):
    """The revisions the folder had before this one, as its manifest says: to be believed when every key here signed it."""
    before = manifest["before"] if isinstance(manifest.get("before"), list) else []
    return [x for x in before if isinstance(x, str) and re.fullmatch(r"[0-9a-f]{64}", x)]


def _signed_with(keys, manifest):
    """The IDs of `keys` that signed it."""
    signed = manifest["signed"] if isinstance(manifest.get("signed"), dict) else {}
    return [n for n in keys if _signs(keys[n], manifest, signed.get(n))]


def _signed_by_all(keys, manifest):
    """Whether every one of `keys` signed it: who saved it knows of every removal that is known here."""
    return bool(keys) and len(_signed_with(keys, manifest)) == len(keys)


def _shuts_out(folder):
    return util.NamedError("removed-here", "the network data in %s leaves out this controller, and nothing was taken: %s" % (folder, util.do(
        "Sync now puts this controller's there", "kiwi-server control push --force puts this controller's there")))


def _not_accepted(folder):
    return util.NamedError("join-not-accepted", "this computer's controller key does not open the network data in %s: it is not accepted yet (on a "
                           "controller: %s), or it was removed: %s" % (folder, util.do("Controllers, Accept", "kiwi-server control accept"), util.do(
                               "Ask to join", "kiwi-server control join NETWORK --dir FOLDER asks again, --identity FILE opens it with "
                               "the recovery key, control push --force puts this controller's there")))


def _not_signed(folder):
    return util.NamedError("folder-not-signed", "the network data in %s is not signed by this network, and nothing was taken: %s" % (folder, util.do(
        "Sync the controller that saved it last, then this one",
        "sync the controller that saved it last, then this one; kiwi-server control push --force puts this one's there")))


def _folder_now(fleet_dir, folder, force=False):
    """_in_folder, and "" only for a folder this controller may begin: one with files and no manifest is being saved by another
    controller, or still syncing (SAVING_MOST), unless this one's own save was cut off. `force`: one that is not complete is empty."""
    try:
        manifest, got, there = _in_folder(folder)
    except KiwiError:
        if not force:
            raise
        manifest, got, there = {}, {}, ""
    mark = os.path.join(fleet_dir, FOLDER_SAVING)
    if there:
        with contextlib.suppress(FileNotFoundError):
            os.remove(mark)
    elif os.path.isfile(mark):
        manifest = {"before": util.read_text(mark).split()}
    elif not force:
        times = [os.stat(p).st_mtime for p in (os.path.join(folder, n) for n in ON_NODE) if os.path.isfile(p)]
        if times and abs(time.time() - max(times)) < SAVING_MOST:
            raise util.NamedError("folder-not-complete", "the folder %s is not complete yet (%s is missing): another controller is saving there, "
                                  "or it is still syncing. Try again later" % (folder, MANIFEST))
    return manifest, got, there


def _from_folder(fleet_dir, st, folder, key=None, keep=None, force=False):
    """({name: bytes}, revision, the revisions before it, whether it may be taken as it is) of the folder, once this controller knows that a
    controller of the network saved them: a key of here signed the manifest. One that not every key here signed was saved by a controller that
    does not know yet who was removed: it is merged after a person's word (_reconcile; with `keep` "here" no file comes back) and not taken as
    it is, and the revisions before it are not believed. When this controller had that very save before, there is nothing new in it: what is
    not here any more was left out since, and no file comes back either. `force`: this controller's data goes there, whatever it holds."""
    manifest, got, there = _folder_now(fleet_dir, folder, force)
    if not there:
        return got, there, _before(manifest), True          # (what this controller's own save noted that was cut off)
    if there == _stamp(fleet_dir, FOLDER_STAMP)[1]:
        return got, there, _folder_before(fleet_dir), True
    keys, copy = _signing_keys(fleet_dir, st, key)
    if _signed_by_all(keys, manifest):
        return got, there, _before(manifest), True
    had, right = there in _folder_had(fleet_dir), _signed_with(keys, manifest)
    if not right and not had and not force and not _signs(copy, manifest, manifest.get("copy")):
        raise _not_signed(folder)
    if keep == "here" or had and keep != "there" or not right and force:
        return {}, there, [], False
    return got, there, [], False


def _plain_store(fleet_dir):
    st = storemod.Store(fleet_dir)
    if not st.exists():
        raise KiwiError("only a secret store goes into a synced folder: %s first" % util.do("Protect", "kiwi-server secrets init"))
    st.sync()
    return st


def push_dir(fleet_dir, fleet_name, folder, force=False, keep=None, key=None):
    with one_sync(fleet_dir):
        return _push_dir(fleet_dir, fleet_name, folder, force, keep, key)


def _push_dir(fleet_dir, fleet_name, folder, force=False, keep=None, key=None):
    st = _plain_store(fleet_dir)
    folder = os.path.abspath(os.path.expanduser(folder))
    _here, then = _stamp(fleet_dir, FOLDER_STAMP)
    got, there, before, _sure = _from_folder(fleet_dir, st, folder, key, keep, force)
    if got and there != then and not force:       # another computer saved there: the two become one here
        key = key or storemod.keyring_key(st.store_id())
        if not key:
            raise KiwiError("the folder's network data changed since this controller last synced, and the controller key "
                            "is not in the keyring: %s" % util.do("Join as controller…", "kiwi-server control pull first, or push --force"))
        _reconcile(fleet_dir, fleet_name, st, got, key, "the folder's network data", keep, FOLDER_STAMP,
                   back=bool(then) and then not in before, folder=folder)
    keys, copy = _signing_keys(fleet_dir, st, key, first=True)
    here = here_digest(fleet_dir, fleet_name)       # (as in push)
    blobs = _blobs(fleet_dir, fleet_name, st)
    os.makedirs(os.path.join(folder, "control"), exist_ok=True)
    manifest = os.path.join(folder, MANIFEST)
    os.makedirs(os.path.join(fleet_dir, "control"), mode=0o700, exist_ok=True)
    # (what a person did not want is not one of those before: the controller that saved it keeps what only it has)
    was = _with(_folder_before(fleet_dir), *before, there if got else "", then)
    util.write_text(os.path.join(fleet_dir, FOLDER_SAVING), "\n".join(was), 0o600)
    if os.path.exists(manifest):
        os.remove(manifest)                 # from here to the new manifest the folder is "not complete"
    for name in ON_NODE:
        path = os.path.join(folder, name)
        if name in blobs:
            util.write_bytes(path, blobs[name], 0o600)
        elif os.path.isfile(path):
            os.remove(path)
    revision = blobs_digest(blobs)
    says = {"revision": revision, "before": was, "files": {n: hashlib.sha256(b).hexdigest() for n, b in blobs.items()}}
    signed = {"signed": {n: _signature(k, says) for n, k in keys.items()}, "copy": _signature(copy, says)}
    util.write_text(manifest, json.dumps(dict(says, **signed), indent=1) + "\n", 0o644)
    _note_had(fleet_dir, there if got and not force else "", then, revision)
    _set_stamp(fleet_dir, here, revision, FOLDER_STAMP, was)
    os.remove(os.path.join(fleet_dir, FOLDER_SAVING))
    _remember_folder(fleet_dir, folder)
    _save_base(fleet_dir, fleet_name, st, key, FOLDER_STAMP)
    st.drop_before()                # a move to combined keys made here: the folder has it now
    return len(blobs)


def _folder_files(folder):
    return {n: util.read_bytes(os.path.join(folder, n)) for n in ON_NODE if os.path.isfile(os.path.join(folder, n))}


def pull_dir(fleet_dir, fleet_name, folder, force=False, key=None, keep=None):
    with one_sync(fleet_dir):
        return _pull_dir(fleet_dir, fleet_name, folder, force, key, keep)


def _pull_dir(fleet_dir, fleet_name, folder, force=False, key=None, keep=None):
    folder = os.path.abspath(os.path.expanduser(folder))
    st = storemod.Store(fleet_dir)
    st.recover_move()
    here, then = _stamp(fleet_dir, FOLDER_STAMP)
    changed_here, sure = False, True
    keep = "there" if force else keep
    if st.exists() and os.path.isfile(_local(fleet_dir, fleet_name, "fleet.yaml")):
        st.sync()
        changed_here = here_digest(fleet_dir, fleet_name) != here and not force     # (no last sync: nothing says it is not)
    had = st.exists()
    if had:
        got, there, before, sure = _from_folder(fleet_dir, st, folder, key, keep)
    else:
        manifest, got, there = _folder_now(fleet_dir, folder)
        before = _before(manifest)
    if not there:
        raise KiwiError("%s holds no network data yet: %s, on a controller that has it" % (folder, util.do("Sync now", "kiwi-server control push --dir")))
    if there == then and os.path.isfile(_local(fleet_dir, fleet_name, "fleet.yaml")):
        if changed_here:
            return None         # nothing new there, only here: the push sends it (None: this copy is newer)
        _end_cut(fleet_dir, fleet_name, st, key, FOLDER_STAMP)
        _remember_folder(fleet_dir, folder)
        return 0
    if changed_here or not sure or not force and (then and then not in before or _older_list(st, got)
                                                 or _written(fleet_dir, fleet_name, st, FOLDER_STAMP)):
        return push_dir(fleet_dir, fleet_name, folder, keep=keep, key=key)      # both changed: it makes one copy of the two and saves it there
    listed = _received(got)
    key = key or storemod.keyring_key(st.store_id() if had else storemod.list_id(listed))
    if not key:
        raise KiwiError("this computer has no controller key for the network in its keyring: %s" % util.do(
            "Join as controller…, with the synced folder", "--identity FILE, or join first (kiwi-server control join <network> --dir %s)" % folder))
    from . import merge
    now, was = {merge.WAYS: got["secrets.recipients"]}, {merge.WAYS: util.read_bytes(st.recipients) if had and os.path.isfile(st.recipients) else b""}
    if had:
        me_out, keys, _out, _new = merge.list_rules(now, was, {}, storemod.public_of(key))
        if me_out:
            try:
                merge.store_tree(got["secrets.age"], key)
            except storemod.WrongKey:
                raise _not_accepted(folder)         # (it was removed: the store is not encrypted for it either)
            raise _shuts_out(folder)
        if keys and not force:
            return push_dir(fleet_dir, fleet_name, folder, keep=keep, key=key)          # (it asks)
    try:
        came = _there_tree(fleet_dir, got, key)
    except storemod.WrongKey:
        raise _not_accepted(folder)
    mine = _tree(fleet_dir, fleet_name, key) if had else {}
    if not had:
        _first(fleet_dir, folder, manifest, came, key, force)
    note = merge.came(mine, came, _came(fleet_dir, key, mine))
    n, put = _take(fleet_dir, fleet_name, st, got, key, FOLDER_STAMP, force, came=note)
    if had:
        _say_who(fleet_dir, now, was)
    _note_had(fleet_dir, there)
    _set_stamp(fleet_dir, put, there, FOLDER_STAMP, before)
    _remember_folder(fleet_dir, folder)
    _save_base(fleet_dir, fleet_name, st, key, FOLDER_STAMP)
    return n


def _first(fleet_dir, folder, manifest, tree, key, force):
    """The first time a computer takes the folder's network data, whose store (`tree`) its `key` opened: every key in that store signed it.
    A computer that did not ask to join here proves it with the recovery key, as for a network backup."""
    if not _signed_by_all(_keys_in(tree)[0], manifest):
        raise _not_signed(folder)
    if storemod.public_of(key) not in {k for _n, k in storemod.list_ways(tree["secrets.recipients"].decode())}:
        raise _shuts_out(folder)
    if not (force or folder_of(fleet_dir) == folder or _signs(storemod.copy_key_from(key), manifest, manifest.get("copy"))):
        raise util.NamedError("folder-not-signed", "this computer cannot check who saved the network data in %s, and nothing was taken: %s" % (
            folder, util.do("Join as controller…, with the synced folder", "--identity FILE with the network's recovery key checks it, "
                            "kiwi-server control join asks to join, --force takes it unchecked")))


def _join_key(st, fleet_dir, folder, key_file):
    """The new controller's key into its keyring, or into `key_file`; its public half."""
    held = storemod.keyring_held(st.store_id()) if not key_file else None    # (no answer: no new key over what it may hold)
    if not key_file and held and storemod.held_pq(held) == st.pq():      # (the other kind: from before a move)
        raise KiwiError("a controller key for this network is in this controller's keyring already (it holds the network "
                        "somewhere, or asked before): %s" % util.do("open its fleet file, then Sync now", "kiwi-server control pull %s --dir %s"
                                                                    % (os.path.join(fleet_dir, "fleet.yaml"), folder)))
    secret, public = storemod.keygen(st.pq())
    if key_file:
        util.write_text(key_file, secret + "\n", 0o600)
    elif not storemod.keyring_change(st.store_id(), held, secret):
        raise KiwiError("no keyring took the controller key (secret-tool): name a file for it with --identity FILE, "
                        "on a disk that is encrypted")
    return public


def request_join(fleet_dir, folder, name, key_file=None):
    """A new computer asks to join through the folder: it makes its key and leaves the public
    half in requests/. Returns the public key."""
    folder = os.path.abspath(os.path.expanduser(folder))
    _manifest, got, there = _in_folder(folder)
    if not there:
        raise KiwiError("%s holds no network data: has a controller pushed there, and has the folder synced?" % folder)
    listed = _received(got)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,27}", name or ""):
        raise KiwiError("a name for this controller: lowercase letters, digits and dashes, like laptop")
    st = storemod.Store(fleet_dir)
    if st.exists() or os.path.isfile(os.path.join(fleet_dir, "fleet.yaml")):
        raise KiwiError("%s holds a network already: join into an empty folder" % fleet_dir)
    os.makedirs(os.path.join(fleet_dir, "control"), mode=0o700, exist_ok=True)
    if any(n == name for n, _k in storemod.list_ways(listed)):
        raise KiwiError("a controller called %s can open this network already: choose another name (--name)" % name)
    if key_file and os.path.isfile(key_file):
        raise KiwiError("%s exists: a controller key file is written once" % key_file)
    was = util.read_bytes(st.recipients) if os.path.isfile(st.recipients) else None
    util.write_bytes(st.recipients, got["secrets.recipients"], 0o644)
    try:
        public = _join_key(st, fleet_dir, folder, key_file)
    except BaseException:           # (a list alone in the folder would keep every later first pull out of it)
        if was is None:
            os.remove(st.recipients)
        else:
            util.write_bytes(st.recipients, was, 0o644)
        raise
    _ask(folder, name, public)
    _remember_folder(fleet_dir, folder)
    return public


def ask_again(fleet_dir, folder, name=None, key=None):
    """A controller that has the network, and whose key does not open the folder's data (any more), or one whose first request waits or was
    denied: it asks with the key it has, under the name it had. Returns (name, public key, whether it had not asked yet). Nobody else
    asks for a computer."""
    folder, st = os.path.abspath(os.path.expanduser(folder)), storemod.Store(fleet_dir)
    key = key or storemod.keyring_key(st.store_id())
    if not key:
        raise KiwiError("this computer has no controller key for the network in its keyring")
    public = storemod.public_of(key)
    waits = next((r["name"] for r in requests(folder) if r["key"] == public), None)
    if waits:
        return waits, public, False
    name = name or next((n for n, k in st.ways() if k == public), None) or socket.gethostname().split(".")[0].lower()
    if any(n == name for n, _k in storemod.list_ways(util.read_text(os.path.join(folder, "secrets.recipients")))):
        raise KiwiError("a controller called %s can open this network already: choose another name (--name)" % name)
    _ask(folder, name, public)
    return name, public, True


def _ask(folder, name, public):
    """This computer's request to join as controller `name` (requests)."""
    os.makedirs(os.path.join(folder, REQUESTS), exist_ok=True)
    util.write_text(os.path.join(folder, REQUESTS, name + ".json"), json.dumps(
        {"name": name, "key": public, "host": socket.gethostname(), "time": int(time.time())}) + "\n", 0o644)


def requests(folder):
    """The computers that ask to join: [{"name", "key", "fingerprint", "host", "time"}]. A person compares the key's fingerprint with
    the one on that computer: whoever can write to the folder can write one."""
    d = os.path.join(os.path.abspath(os.path.expanduser(folder)), REQUESTS)
    out = []
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not f.endswith(".json"):
            continue
        try:
            r = json.loads(util.read_text(os.path.join(d, f)))
        except ValueError:
            continue
        if (isinstance(r, dict) and isinstance(r.get("name"), str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,27}", r["name"])
                and r["name"] + ".json" == f and storemod.is_public(r.get("key"))):
            out.append({"name": r["name"], "key": r["key"], "fingerprint": storemod.fingerprint(r["key"]),
                        "host": re.sub(r"[^\w .-]", "?", str(r.get("host") or "?"))[:60],
                        "time": r["time"] if isinstance(r.get("time"), int) else 0})
    return out


def answer(fleet_dir, fleet_name, folder, name, accept, fingerprint=None):
    """Accept (the computer's key becomes one of the store's, and the folder gets the fleet
    encrypted for it too) or deny a request. Needs the open store to accept, and the `fingerprint` of the key that a person was shown."""
    folder = os.path.abspath(os.path.expanduser(folder))
    req = next((r for r in requests(folder) if r["name"] == name), None)
    if not req:
        raise KiwiError("nobody called %s asks to join as controller" % name)
    path = os.path.join(folder, REQUESTS, name + ".json")
    if not accept:
        os.remove(path)
        return
    if req["fingerprint"] != fingerprint:
        raise KiwiError("the request of %s has another key now, with the fingerprint %s: nothing was accepted. Compare it on that computer again"
                        % (name, req["fingerprint"]))
    st = _plain_store(fleet_dir)
    if not st.is_open():
        raise util.NamedError("store-locked", "the secret store is closed: %s" % util.do("Open it first", "kiwi-server secrets open first"))
    there = _folder_now(fleet_dir, folder)[2]
    _here, then = _stamp(fleet_dir, FOLDER_STAMP)
    if there and there != then:
        raise KiwiError("the folder's network data is newer than this controller's: %s first" % util.do("Sync now", "kiwi-server control pull"))
    st.add(name, req["key"])
    os.remove(path)
    push_dir(fleet_dir, fleet_name, folder)
