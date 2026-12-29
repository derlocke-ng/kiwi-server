"""netcup's Server Control Panel, driven from here: what the first hardware
round did by hand in a web panel (upload an ISO, attach it, boot from it, wait
for the power-off, detach it, read which disk a server really has).

SCP's REST API, OpenAPI at <BASE>/scp-core/api/v1/openapi. Login is Keycloak's
device flow, so no password ever passes through here; the refresh token is kept
in the fleet's secrets and lives while it is used once in 30 days.
"""
import hashlib
import ipaddress
import http.client
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from . import thin, util
from .util import KiwiError

BASE = "https://www.servercontrolpanel.de"
CLIENT_ID = "scp"
AUTH = "/realms/scp/protocol/openid-connect"
API = "/scp-core/api/v1"

# what the installer calls a disk behind each of netcup's drivers: crumble's ISO
# said /dev/vda for a SATA disk and stopped in the live system
DEVICE_BY_DRIVER = {"VIRTIO": "/dev/vda", "VIRTIO_SCSI": "/dev/sda", "SATA": "/dev/sda", "IDE": "/dev/sda"}

NEVER = "KIWI_NEVER"     # servers never to change, by id or address, space separated (a guard for tests next to live ones)
TASK_SECONDS = 2
HTTP_TIMEOUT = 120


def server_id(value, expected=None):
    # The API can spell 7 as "007". A lock, a record and a power request must all name the same server.
    from .providers import Changed
    try:
        if not isinstance(value, (str, int)) or not str(value).isdecimal():
            raise ValueError
        sid = int(value)
    except ValueError:
        raise Changed("netcup did not give a valid server number") from None
    if expected is not None and sid != expected:
        raise Changed("netcup returned server %s for %s. Check the server again." % (sid, expected))
    return sid


class _Told:
    """What is uploaded, read through this: how far it is, every few minutes (a job that says nothing for an hour is ended)."""

    EVERY = 300

    def __init__(self, f, size, say, clock=time.monotonic):
        self.f, self.size, self.say, self.clock = f, size, say, clock
        self.sent, self.last = 0, clock()
        self.digest = hashlib.sha256()

    def read(self, n=-1):
        data = self.f.read(n)
        self.digest.update(data)
        self.sent += len(data)
        if data and self.clock() - self.last >= self.EVERY:
            self.last = self.clock()
            self.say("%d of %d MB uploaded" % (self.sent >> 20, self.size >> 20))
        return data


class Netcup:
    def __init__(self, token_path, base=BASE):
        self.token_path = token_path
        self.base = base.rstrip("/")
        self.access = None
        self._refresh = None
        self._private = set()
        self.expires = 0.0
        self._user_id = None

    # ---- HTTP -----------------------------------------------------------------

    def public(self, text):
        if not isinstance(text, str) or any(x and x in text for x in self._private):
            return ""
        return text

    def _message(self, text):
        # A proxy can echo a header or the signed upload URL in its reason for a refusal.
        text = self.public(text)
        if any(x in text.lower() for x in ("authorization", "bearer ", "access_token", "refresh_token", "device_code", "://", "x-amz-")):
            return ""
        return text

    def _detail(self, payload):
        detail = payload.decode(errors="replace").strip()
        try:
            answer = json.loads(detail)
            detail = answer.get("message") if isinstance(answer, dict) else ""
        except ValueError:
            if detail.startswith(("<", "{", "[")):
                return ""
        return self._message(detail)[:200]

    def _http(self, method, url, data=None, headers=None):
        try:
            req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
            try:
                r = urllib.request.urlopen(req, timeout=HTTP_TIMEOUT)
            except urllib.error.HTTPError as e:
                r = e
            with r:
                return r.status, r.read()
        except (OSError, ValueError, http.client.HTTPException) as e:
            # a connection netcup dropped (seen as a traceback in `next`, 17 Nov 2026), or a time-out
            # A storage URL carries permission to upload. Never put it in a job's log.
            path = url.split("?")[0].removeprefix(self.base + API)
            if method == "PUT":
                what = "the ISO upload"
            elif url.startswith(self.base + AUTH):
                what = "the login"
            elif path == "/servers":
                what = "the list of servers"
            elif path.startswith("/servers/"):
                sid, _, part = path.removeprefix("/servers/").partition("/")
                what = {"iso": "the ISO on ", "disks": "the disks of ", "snapshots": "the snapshots of "}.get(part, "") + "server " + sid
            elif path.startswith("/tasks/"):
                what = "the running task"
            elif path.startswith("/users/"):
                what = "the stored ISO"
            else:
                what = "the request"
            reason = self._message(str(getattr(e, "reason", ""))) or type(e).__name__
            raise KiwiError("netcup did not answer for %s (%s). Please try again in a minute." % (what, reason)) from None

    def _form(self, path, **fields):
        status, payload = self._http("POST", self.base + AUTH + path, urllib.parse.urlencode(fields).encode(),
                                     {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
        try:
            return status, json.loads(payload.decode() or "{}")
        except ValueError:
            if status >= 500:
                raise KiwiError("netcup's login is not available just now (%d)" % status)
            raise KiwiError("netcup's login answered %d with something that is not JSON" % status)

    def api(self, method, path, body=None, query=None, content_type="application/json"):
        if method != "GET":
            sid = path.split("/")[2] if path.startswith("/servers/") else ""
            if sid and plain(sid.split(":")[0]) in never():
                raise KiwiError("netcup server %s is listed in %s. Nothing was changed there." % (sid.split(":")[0], NEVER))
        url = self.base + API + path + ("?" + urllib.parse.urlencode(query) if query else "")
        headers = {"Authorization": "Bearer " + self._token(), "Accept": "application/json"}
        data = json.dumps(body).encode() if body is not None else None
        if method != "GET":      # netcup answers 400 to a POST without one, body or not
            headers["Content-Type"] = content_type
        status, payload = self._http(method, url, data, headers)
        if status >= 300:
            raise KiwiError("netcup %s %s: %d %s" % (method, self._message(path), status, self._detail(payload)))
        return json.loads(payload.decode()) if payload else None

    # ---- login ----------------------------------------------------------------

    def login(self):
        """Pause while Kiwi shows the page and code. Only this connection needs the device code."""
        status, d = self._form("/auth/device", client_id=CLIENT_ID, scope="offline_access openid")
        self._private.update((d.get("device_code"), d.get("user_code")))
        if status != 200:
            raise KiwiError("netcup refused the login: %d %s" % (status, self._message(d.get("error_description") or d.get("error"))))
        yield {"show": d["verification_uri_complete"], "code": str(d.get("user_code") or "")}
        interval = int(d.get("interval") or 5)
        deadline = time.time() + int(d.get("expires_in") or 600)
        while time.time() < deadline:
            time.sleep(interval)
            status, t = self._form("/token", grant_type="urn:ietf:params:oauth:grant-type:device_code",
                                   device_code=d["device_code"], client_id=CLIENT_ID)
            if status == 200:
                self._keep(t)
                yield {"token": self.token_path}
                return
            if t.get("error") == "authorization_pending":
                continue
            if t.get("error") == "slow_down":
                interval += 5
                continue
            raise KiwiError("netcup login failed: %s" % self._message(t.get("error_description") or t.get("error")))
        raise KiwiError("the netcup login timed out: nobody confirmed it in time")

    def _keep(self, t):
        self.access, self._refresh = t["access_token"], t["refresh_token"]
        # A later refusal can still quote the credentials from before a refresh.
        self._private.update((self.access, self._refresh))
        self.expires = time.time() + int(t.get("expires_in") or 300)
        try:
            was = json.loads(util.read_bytes(self.token_path).decode()).get("refresh_token")
        except (OSError, ValueError, AttributeError):
            was = None
        if was == t["refresh_token"]:
            return                      # the same: the file stays as it is (a copy elsewhere does not see a change)
        os.makedirs(os.path.dirname(self.token_path), mode=0o700, exist_ok=True)
        # when it was kept: two copies of a fleet that both signed in again keep the newer (merge.py)
        util.write_bytes(self.token_path, json.dumps({"refresh_token": t["refresh_token"], "at": int(time.time())}).encode(), 0o600)

    def _token(self):
        if self.access and time.time() < self.expires - 20:
            return self.access
        if not os.path.isfile(self.token_path):
            raise util.Worded("not logged in to netcup: kiwi-server vps login <network>", "not logged in to netcup yet")
        self._refresh = json.loads(util.read_bytes(self.token_path).decode())["refresh_token"]
        self._private.add(self._refresh)
        status, t = self._form("/token", grant_type="refresh_token", refresh_token=self._refresh, client_id=CLIENT_ID)
        if status != 200:
            raise util.Worded("the netcup login has expired: kiwi-server vps login <network>",
                              "the netcup login has expired: log in to netcup again")
        self._keep(t)
        return self.access

    def user_id(self):
        if self._user_id is None:
            status, payload = self._http("GET", self.base + AUTH + "/userinfo",
                                         headers={"Authorization": "Bearer " + self._token(), "Accept": "application/json"})
            info = json.loads(payload.decode() or "{}") if status == 200 else {}
            if not info.get("id"):
                raise KiwiError("netcup did not say which user this is (userinfo answered %d)" % status)
            self._user_id = info["id"]
        return self._user_id

    # ---- servers --------------------------------------------------------------

    def servers(self):
        return self.api("GET", "/servers") or []

    def server(self, sid):
        server = self.api("GET", "/servers/%d" % sid, query={"loadServerLiveInfo": "true"})
        server["id"] = server_id(server.get("id"), sid)
        return server

    def find(self, ref):
        """A server by id, address, name, hostname or nickname."""
        ref = str(ref)
        if ref.isdecimal():
            return self.server(server_id(ref))
        try:
            ipaddress.ip_address(ref)
            rows = self.api("GET", "/servers", query={"ip": ref}) or []
        except ValueError:
            rows = [s for s in self.servers() if ref in (s.get("name"), s.get("hostname"), s.get("nickname"))]
        if len(rows) != 1:
            raise util.Worded("%s names %s netcup server%s (kiwi-server vps list)"
                              % (ref, "no" if not rows else str(len(rows)), "" if len(rows) == 1 else "s"),
                              "%s names %s netcup server%s" % (ref, "no" if not rows else str(len(rows)), "" if len(rows) == 1 else "s"))
        return self.server(server_id(rows[0].get("id")))

    def disks(self, sid):
        return self.api("GET", "/servers/%d/disks" % sid) or []

    def format_disk(self, sid, name):
        """All data on it is gone. netcup refuses it while the server runs, or while it has a snapshot."""
        self.wait(self.api("POST", "/servers/%d/disks/%s:format" % (sid, urllib.parse.quote(name, safe=""))), "formatting the disk %s" % name)

    def state(self, sid):
        return (self.server(sid).get("serverLiveInfo") or {}).get("state")

    def wait(self, task, what):
        if not task or "uuid" not in task:
            return
        deadline = time.time() + 900
        while time.time() < deadline:
            t = self.api("GET", "/tasks/%s" % task["uuid"])
            if t["state"] == "FINISHED":
                return
            if t["state"] in ("ERROR", "CANCELED", "ROLLBACK"):
                reason = self._message((t.get("responseError") or {}).get("message") or t.get("message"))
                raise KiwiError("netcup: %s failed: %s" % (what, reason or t["state"]))
            time.sleep(TASK_SECONDS)
        raise KiwiError("netcup: %s did not finish" % what)

    def power(self, sid, on):
        q = None if on else {"stateOption": "POWEROFF"}
        self.wait(self.api("PATCH", "/servers/%d" % sid, {"state": "ON" if on else "OFF"}, q, "application/merge-patch+json"),
                  "powering %s" % ("on" if on else "off"))

    def boot_order(self, sid, order):
        self.wait(self.api("PATCH", "/servers/%d" % sid, {"bootorder": order}, None, "application/merge-patch+json"), "the boot order")

    # ---- ISOs -----------------------------------------------------------------

    def upload_iso(self, key, path, say=util.say, sha256=None):
        d = self.api("POST", "/users/%s/isos/%s" % (self.user_id(), urllib.parse.quote(key)), query={"multipart": "false"})
        size = thin.size(path)
        with thin.open_media(path) as f:
            sent = _Told(f, size, say)
            status, payload = self._http("PUT", d["presignedUrl"], sent,
                                         {"Content-Length": str(size), "Content-Type": "application/octet-stream"})
        if status >= 300:
            raise KiwiError("netcup's storage refused the ISO: %d %s" % (status, self._detail(payload)))

        if sha256 and sent.digest.hexdigest() != sha256:
            raise KiwiError("The install media changed during upload. Nothing was attached. Make the install media again.")

    def delete_iso(self, key):
        self.api("DELETE", "/users/%s/isos/%s" % (self.user_id(), urllib.parse.quote(key)))

    def stored_isos(self):
        """The names of the images in the account's storage."""
        return [str(x.get("key") or "") for x in self.api("GET", "/users/%s/isos" % self.user_id()) or [] if isinstance(x, dict)]

    def attach_iso(self, sid, key):
        self.wait(self.api("POST", "/servers/%d/iso" % sid, {"userIsoName": key, "changeBootDeviceToCdrom": True}), "attaching the ISO")

    def detach_iso(self, sid):
        self.wait(self.api("DELETE", "/servers/%d/iso" % sid), "detaching the ISO")

    def attached_iso(self, sid):
        d = self.api("GET", "/servers/%d/iso" % sid)
        if isinstance(d, dict):
            if d.get("isoAttached") is False:
                return None
            if d.get("isoAttached") is True and isinstance(d.get("iso"), str) and d["iso"]:
                return d["iso"]
        raise KiwiError("Cannot tell which ISO is attached to server %s. Check it at netcup." % sid)

    # ---- snapshots ------------------------------------------------------------
    # A snapshot is netcup's copy of the server's disk at that moment, kept with the server (not a
    # backup: it goes with the server). Online, it is taken while the server runs; netcup says
    # beforehand (dry run) whether that is possible.

    def snapshots(self, sid):
        return sorted(self.api("GET", "/servers/%d/snapshots" % sid) or [], key=lambda x: x.get("creationTime") or "")

    def snapshot_problems(self, sid, online):
        """What stands in the way of a snapshot: netcup's own words, [] when nothing does."""
        try:
            found = self.api("POST", "/servers/%d/snapshots:dryrun" % sid, {"onlineSnapshot": bool(online)}) or []
        except KiwiError as e:
            return [str(e)]
        return [self._message(x.get("message") or str(x.get("code") or "")) for x in found if isinstance(x, dict)] if isinstance(found, list) else []

    def snapshot(self, sid, name, description="", online=True):
        self.wait(self.api("POST", "/servers/%d/snapshots" % sid,
                           {"name": name, "description": description or None, "onlineSnapshot": bool(online)}),
                  "the snapshot %s" % name)

    def revert(self, sid, name):
        self.wait(self.api("POST", "/servers/%d/snapshots/%s/revert" % (sid, urllib.parse.quote(name))),
                  "going back to the snapshot %s" % name)

    def delete_snapshot(self, sid, name):
        self.wait(self.api("DELETE", "/servers/%d/snapshots/%s" % (sid, urllib.parse.quote(name))),
                  "removing the snapshot %s" % name)

    # ---- the rescue system ------------------------------------------------------
    # netcup's own small Linux, started instead of the server's system at its next start: the disk
    # stays as it is, and root logs in with a password netcup makes. For a machine that no longer
    # starts.

    def rescue(self, sid):
        """{"active": bool, "password": str or None}"""
        return self.api("GET", "/servers/%d/rescuesystem" % sid) or {}

    def rescue_on(self, sid):
        self.wait(self.api("POST", "/servers/%d/rescuesystem" % sid), "starting the rescue system")

    def rescue_off(self, sid):
        self.wait(self.api("DELETE", "/servers/%d/rescuesystem" % sid), "leaving the rescue system")


def plain(word):
    word = str(word)
    return str(server_id(word)) if word.isdecimal() else word


def never():
    """The server ids and addresses KIWI_NEVER names: nothing here changes them."""
    return {plain(word) for word in os.environ.get(NEVER, "").split()}


def addresses(server, fields=("ip",)):
    return [a[k] for group in ("ipv4Addresses", "ipv6Addresses") for a in server.get(group) or []
            for k in fields if isinstance(a.get(k), str) and a[k]]


def untouchable(server):
    """Is this server one KIWI_NEVER names, by its id or one of its addresses?"""
    return bool(never().intersection([plain(server.get("id")), *addresses(server, ("ip", "networkPrefix"))]))


def disk_key(disk):
    """A disk as the provider describes it, to compare."""
    return sorted((str(k), repr(v)) for k, v in disk.items())


def device_for(disk):
    return DEVICE_BY_DRIVER.get(disk.get("storageDriver"))


# The hardware drill starts with an open SCP connection.
def install(client, server, *args, **kw):
    from . import install as installer, providers
    installer.install(providers.using(client), providers._server(server), *args, **kw)


def boot_live(client, server, *args, **kw):
    from . import install as installer, providers
    return installer.boot_live(providers.using(client), providers._server(server), *args, **kw)
