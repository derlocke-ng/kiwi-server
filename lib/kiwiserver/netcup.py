"""netcup's Server Control Panel, driven from here: what the first hardware
round did by hand in a web panel (upload an ISO, attach it, boot from it, wait
for the power-off, detach it, read which disk a server really has).

SCP's REST API, OpenAPI at <BASE>/scp-core/api/v1/openapi. Login is Keycloak's
device flow, so no password ever passes through here; the refresh token is kept
in secrets/netcup.token and lives while it is used once in 30 days.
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
POLL_SECONDS = 15
TASK_SECONDS = 2
INSTALL_TIMEOUT = 3600
HTTP_TIMEOUT = 120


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
        self.expires = 0.0
        self._user_id = None

    # ---- HTTP -----------------------------------------------------------------

    def _http(self, method, url, data=None, headers=None):
        req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        try:
            try:
                r = urllib.request.urlopen(req, timeout=HTTP_TIMEOUT)
            except urllib.error.HTTPError as e:
                r = e
            with r:
                return r.status, r.read()
        except (OSError, http.client.HTTPException) as e:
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
            raise KiwiError("netcup did not answer for %s (%s). Please try again in a minute." % (what, getattr(e, "reason", "") or type(e).__name__))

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
        if method != "GET":                     # nothing that changes a server listed in KIWI_NEVER
            sid = path.split("/")[2] if path.startswith("/servers/") else ""
            if sid and sid.split(":")[0] in never():
                raise KiwiError("netcup server %s is listed in %s: nothing is changed there" % (sid.split(":")[0], NEVER))
        url = self.base + API + path + ("?" + urllib.parse.urlencode(query) if query else "")
        headers = {"Authorization": "Bearer " + self._token(), "Accept": "application/json"}
        data = json.dumps(body).encode() if body is not None else None
        if method != "GET":      # netcup answers 400 to a POST without one, body or not
            headers["Content-Type"] = content_type
        status, payload = self._http(method, url, data, headers)
        if status >= 300:
            detail = payload.decode(errors="replace").strip()
            try:
                detail = json.loads(detail).get("message") or detail
            except (ValueError, AttributeError):
                pass
            raise KiwiError("netcup %s %s: %d %s" % (method, path, status, detail[:200]))
        return json.loads(payload.decode()) if payload else None

    # ---- login ----------------------------------------------------------------

    def login(self, show, code=None):
        """The device flow: `show` gets the page to open (`code`, if given, the code that page shows); returns
        once signed in."""
        status, d = self._form("/auth/device", client_id=CLIENT_ID, scope="offline_access openid")
        if status != 200:
            raise KiwiError("netcup refused the login: %d %s" % (status, d.get("error_description") or d.get("error")))
        if code is not None:
            code(str(d.get("user_code") or ""))
        show(d["verification_uri_complete"])
        interval = int(d.get("interval") or 5)
        deadline = time.time() + int(d.get("expires_in") or 600)
        while time.time() < deadline:
            time.sleep(interval)
            status, t = self._form("/token", grant_type="urn:ietf:params:oauth:grant-type:device_code",
                                   device_code=d["device_code"], client_id=CLIENT_ID)
            if status == 200:
                self._keep(t)
                return
            if t.get("error") == "authorization_pending":
                continue
            if t.get("error") == "slow_down":
                interval += 5
                continue
            raise KiwiError("netcup login failed: %s" % (t.get("error_description") or t.get("error")))
        raise KiwiError("the netcup login timed out: nobody confirmed it in time")

    def _keep(self, t):
        self.access = t["access_token"]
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
        refresh = json.loads(util.read_bytes(self.token_path).decode())["refresh_token"]
        status, t = self._form("/token", grant_type="refresh_token", refresh_token=refresh, client_id=CLIENT_ID)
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
        return self.api("GET", "/servers/%d" % sid, query={"loadServerLiveInfo": "true"})

    def find(self, ref):
        """A server by id, address, name, hostname or nickname."""
        ref = str(ref)
        if ref.isdecimal():
            return self.server(int(ref))
        try:
            ipaddress.ip_address(ref)
            rows = self.api("GET", "/servers", query={"ip": ref}) or []
        except ValueError:
            rows = [s for s in self.servers() if ref in (s.get("name"), s.get("hostname"), s.get("nickname"))]
        if len(rows) != 1:
            raise util.Worded("%s names %s netcup server%s (kiwi-server vps list)"
                              % (ref, "no" if not rows else str(len(rows)), "" if len(rows) == 1 else "s"),
                              "%s names %s netcup server%s" % (ref, "no" if not rows else str(len(rows)), "" if len(rows) == 1 else "s"))
        return self.server(rows[0]["id"])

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
                raise KiwiError("netcup: %s failed: %s" % (what, (t.get("responseError") or {}).get("message") or t.get("message") or t["state"]))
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
            raise KiwiError("netcup's storage refused the ISO: %d %s" % (status, payload.decode(errors="replace")[:200]))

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
        return [str(x.get("message") or x.get("code") or x) for x in found if isinstance(x, dict)] if isinstance(found, list) else []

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


def never():
    """The server ids and addresses KIWI_NEVER names: nothing here changes them."""
    return set(os.environ.get(NEVER, "").split())


def untouchable(server):
    """Is this server one KIWI_NEVER names, by its id or one of its addresses?"""
    names = never()
    return bool(names) and (str(server.get("id")) in names
                            or any(a.get("ip") in names for a in server.get("ipv4Addresses") or []))


def disk_key(disk):
    """A disk as the provider describes it, to compare."""
    return sorted((str(k), repr(v)) for k, v in disk.items())


def device_for(disk):
    return DEVICE_BY_DRIVER.get(disk.get("storageDriver"))


def probe(client, server):
    """What a server is, as data: what the fleet file's disk: should say among it."""
    sid = server["id"]
    live = server.get("serverLiveInfo") or {}
    return {"id": sid, "name": server.get("name"), "hostname": server.get("hostname"), "nickname": server.get("nickname"),
            "state": live.get("state"), "architecture": server.get("architecture"), "uefi": live.get("uefi"),
            "rescue": server.get("rescueSystemActive"), "cpus": live.get("cpuCount"),
            "memory_mib": live.get("maxServerMemoryInMiB"), "bootorder": live.get("bootorder"),
            "addresses": [a["ip"] for a in server.get("ipv4Addresses") or []],
            "disks": [{"name": d["name"], "mib": d.get("capacityInMiB"), "driver": d.get("storageDriver"), "device": device_for(d)}
                      for d in client.disks(sid)],
            "iso": client.attached_iso(sid)}


def _check_attached(client, sid, key):
    if client.attached_iso(sid) != key:
        if key is None:
            raise KiwiError("An ISO is still attached to server %s. Check it at netcup before starting it." % sid)
        raise KiwiError("Server %s no longer has %s attached. Check its install media at netcup before starting it." % (sid, key))


def _boot(client, server, iso_path, key, say, check, sha256, check_provider, live=False, previous=None):
    sid = server["id"]
    order = (server.get("serverLiveInfo") or {}).get("bootorder") or ["HDD", "CDROM", "NETWORK"]
    say("uploading %s (%d MB)" % (thin.name_of(iso_path), thin.size(iso_path) >> 20))
    client.upload_iso(key, iso_path, sha256=sha256)
    old = client.attached_iso(sid)
    state = client.state(sid)
    check_provider()
    check()
    if state != "SHUTOFF":
        say("powering off")
        client.power(sid, False)
    try:
        client.attach_iso(sid, key)
        if not live:
            say("booting the installer")
        check_provider()
        _check_attached(client, sid, key)
        check()         # a sync can arrive even while netcup answers the last question
    except (KiwiError, OSError, KeyboardInterrupt):
        # A later power-on must not start an image we just rejected. Leave anybody else's ISO alone.
        try:
            attached = client.attached_iso(sid)
            if attached == key:
                client.detach_iso(sid)
                attached = client.attached_iso(sid)
            if old == key or old not in (None, previous) or attached not in (None, old):
                raise KiwiError("Check the previous ISO at netcup.")
            if old and not attached:
                client.attach_iso(sid, old)
            client.boot_order(sid, order)
            if state == "RUNNING" and old:
                check_provider(old)         # (its settings; asks the provider nothing: a lookup that fails now keeps no server off)
            _check_attached(client, sid, old)
            if state == "RUNNING":
                client.power(sid, True)
        except (KiwiError, OSError) as e:
            say("The server is off. Check the attached ISO before starting the server. %s may still be attached (%s)." % (key, e))
        raise
    # A lost power-on reply can mean the installer or the RAM master is running. Both still need their ISO.
    client.power(sid, True)
    return order, old


def boot_live(client, server, iso_path, key, say, check, sha256, previous, check_provider=lambda restore=None: None):
    """A RAM master: its image stays attached and is what it boots, every time. A new image
    replaces the one attached before. Remove only an image we put there. It could be a person's own rescue ISO."""
    _order, old = _boot(client, server, iso_path, key, say, check, sha256, check_provider, live=True, previous=previous)
    say("booting the OS image from RAM")
    if old and old == previous and old != key:
        try:
            client.delete_iso(old)
            return old
        except KiwiError as e:
            say("the OS image before (%s) stays in netcup's storage: %s" % (old, e))


def install(client, server, iso_path, key, say, check=lambda: None, sha256=None, check_provider=lambda restore=None: None):
    """Upload, attach, boot from it, wait for the installer's power-off, detach,
    the disk first in the boot order again, the ISO out of netcup's store, power on.
    The caller has recorded the install already: even a lost answer to attach can leave a bootable installer."""
    sid = server["id"]
    order, _old = _boot(client, server, iso_path, key, say, check, sha256, check_provider)
    started, ran = time.time(), False
    while time.time() - started < INSTALL_TIMEOUT:
        time.sleep(POLL_SECONDS)
        state = client.state(sid)
        ran = ran or state == "RUNNING"
        if ran and state == "SHUTOFF":
            break
    else:
        raise KiwiError("the installer did not power off within %d minutes; the ISO is still attached, as %s in netcup's storage"
                        % (INSTALL_TIMEOUT / 60, key))
    say("installed in %d minutes: detaching the ISO, booting from the disk" % ((time.time() - started) / 60))
    _check_attached(client, sid, key)
    client.detach_iso(sid)
    client.boot_order(sid, ["HDD"] + [b for b in order if b != "HDD"])
    client.delete_iso(key)
    # The installer has finished. Its local file and settings can be gone. Only the disk should boot now.
    _check_attached(client, sid, None)
    client.power(sid, True)
