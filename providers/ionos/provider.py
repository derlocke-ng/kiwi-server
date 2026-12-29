#!/usr/bin/env python3
"""IONOS Cloud API v6. Each invocation handles one Kiwi question."""
import base64
import contextlib
import email.utils
import http.client
import ipaddress
import json
import re
import signal
import ssl
import sys
import time
import urllib.parse

BASE = "https://api.ionos.com/cloudapi/v6"
UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
TIMEOUT = 900
PAGE = 100

CHECK_ORDER = "Check the IONOS Cloud Console for an existing order under this name, its running state and its IP address."


NO_CARD = "It has no network card yet. Add one in the IONOS Cloud Console."


def has_address(addresses):
    for value in addresses:
        if isinstance(value, str):
            with contextlib.suppress(ValueError):
                if not ipaddress.ip_address(value).is_unspecified:
                    return True
    return False


class Error(Exception):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


def send(**line):
    print(json.dumps(line), flush=True)


def expired(*_):
    raise Error("away", "The IONOS request timed out.")


def delay(value, attempt):
    if value:
        if value.isdecimal():
            return int(value)
        try:
            return max(0, email.utils.parsedate_to_datetime(value).timestamp() - time.time())
        except (ValueError, TypeError, OverflowError):
            pass
    return 2 ** attempt


def uuid(value):
    if not isinstance(value, str) or not UUID.fullmatch(value):
        raise Error("refused", "Use an IONOS UUID.")
    return value.lower()


def same_address(value):
    """One spelling for one address. Anything else stays as it is."""
    if not isinstance(value, str):
        return value
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def server_path(id):
    dc, sep, server = id.partition("/")
    if not sep:
        raise Error("refused", "Use DATACENTER/SERVER as the server ID.")
    return "/datacenters/%s/servers/%s" % (uuid(dc), uuid(server))


def state_of(record):
    state = record["properties"]["vmState"]
    # A Cube is suspended, every other server is shut off.
    return {"RUNNING": "on", "SHUTOFF": "off", "SUSPENDED": "off"}.get(state, state)


def architecture(family):
    family = (family or "").upper()
    if family.startswith(("INTEL_", "AMD_")) or family in ("AMD64", "X86_64"):
        return "AMD64"
    if family in ("ARM64", "AARCH64"):
        return "ARM64"
    return None


def sentence(raw, private):
    """The company's own sentence about a refusal, as " It said: …": messages[].message. Nothing where it could hold a login."""
    try:
        said = json.loads(raw)
        words = [m["message"] for m in said["messages"]]
    except (ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError):
        return ""
    text = " ".join("".join(c if c.isprintable() else " " for c in " ".join(w for w in words if isinstance(w, str))).split())
    if any(isinstance(p, str) and p and p in text for p in private) or re.search(r"(?i)authorization\s*:|\b(bearer|basic)\s+\S{12,}", text):
        return ""
    # (a long run of characters is what we sent, or a key: never a word of the reason)
    text = re.sub(r"\S{49,}", "…", text)
    return " It said: " + (text if len(text) <= 200 else text[:199] + "…") if text else ""


class Ionos:
    def __init__(self, credentials, api=None):
        self.login = credentials
        token, user, password = (credentials.get(k, "") for k in ("token", "user", "password"))
        if not all(isinstance(v, str) for v in (token, user, password)):
            raise Error("sign-in", "Check the login fields.")
        if token and not user and not password and token.isascii() and token.isprintable():
            self.auth = "Bearer " + token
            self.credentials = {"token": token}
        elif user and password and not token and ":" not in user:
            pair = base64.b64encode((user + ":" + password).encode()).decode()
            self.auth = "Basic " + pair
            self.credentials = {"user": user, "password": password}
        else:
            raise Error("sign-in", "Use either a token or a user and password.")
        self.secret = token or password
        self.base = urllib.parse.urlsplit(api or BASE)
        u = self.base
        if (u.username is not None or u.query or u.fragment or u.scheme not in ("http", "https")
                or (api and api != BASE and u.hostname not in ("127.0.0.1", "::1", "localhost"))
                or u.path.rstrip("/") not in ("", "/cloudapi/v6")):
            raise Error("refused", "Check the Cloud API address.")
        self.deadline = time.monotonic() + TIMEOUT

    def _pause(self, seconds=2):
        if time.monotonic() + seconds >= self.deadline:
            expired()
        time.sleep(seconds)

    def _http(self, method, path, body):
        u = self.base
        seconds = min(30, self.deadline - time.monotonic())
        if seconds <= 0:
            expired()
        if u.scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs()
            conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=seconds, context=context)
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port, timeout=seconds)
        headers = {"Authorization": self.auth, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        with contextlib.closing(conn):
            conn.request(method, "/cloudapi/v6" + path, data, headers)
            with conn.getresponse() as r:
                # A truncated POST reply cannot confirm a refusal.
                return r.status, r.headers, r.read() if r.status < 300 or method == "POST" else r.read(65536)

    def _call(self, method, path, body=None, *, order=None):
        for attempt in range(4):
            status, headers, raw = self._http(method, path, body)
            if method == "GET" and (status == 429 or 500 <= status < 600) and attempt < 3:
                self._pause(delay(headers.get("Retry-After"), attempt))
                continue
            if status >= 300:
                kind = {401: "sign-in", 404: "not-found", 409: "busy", 423: "busy", 429: "busy"}.get(status, "refused")
                if status >= 500 or status == 408:
                    kind = "away"
                if order and 400 <= status < 500 and status not in (408, 409, 425, 429):
                    self._forget(order)
                raise Error(kind, "IONOS declined the request (HTTP %d).%s" % (status, sentence(raw, [self.auth.partition(" ")[2], *self.credentials.values()])))
            if method != "GET":
                if status != 202:
                    raise Error("away", "IONOS did not confirm a queued request.")
                if not order:
                    self._wait(headers.get("Location"))
            elif status != 200:
                raise Error("away", "IONOS did not return the resource.")
            try:
                result = json.loads(raw) if raw else None
                return (result, headers.get("Location")) if order else result
            except ValueError:
                raise Error("away", "IONOS returned unreadable JSON.")

    def _wait(self, location):
        # Use only the request ID. Never follow a server-supplied URL.
        if not location:
            raise Error("away", "IONOS omitted the request status address.")
        u = urllib.parse.urlsplit(location)
        match = re.fullmatch(r"/cloudapi/v6(/requests/([a-zA-Z0-9_-]+)/status)", u.path)
        if (not match or u.query or u.fragment or self.secret in match[2]
                or (u.scheme or u.netloc) and (u.scheme, u.netloc) != (self.base.scheme, self.base.netloc)):
            raise Error("refused", "Invalid IONOS request status address.")
        send(say="Waiting for IONOS.")
        while True:
            metadata = self._call("GET", match[1])["metadata"]
            status = metadata["status"]
            if any(target.get("status") == "FAILED" for target in metadata.get("targets") or []):
                raise Error("refused", "An IONOS request target failed.")
            if status == "DONE":
                return
            if status not in ("QUEUED", "RUNNING"):
                raise Error("refused", "The IONOS request failed.")
            self._pause()

    def _items(self, path):
        # Rebuild offsets locally. Neither href nor a pagination link gets the login.
        offset, seen = 0, set()
        while True:
            page = self._call("GET", path + "?depth=1&offset=%d&limit=%d" % (offset, PAGE))
            items = page["items"]
            if not isinstance(items, list) or page.get("offset", offset) != offset:
                raise Error("away", "Invalid IONOS page.")
            for item in items:
                key = uuid(item["id"])
                if key in seen:
                    raise Error("away", "IONOS repeated an item while paging.")
                seen.add(key)
                yield item
            if "_links" in page:
                if not page["_links"].get("next"):
                    return
            elif len(items) < page.get("limit", PAGE):
                return
            if not items:
                raise Error("away", "IONOS returned an empty intermediate page.")
            offset += len(items)

    def account(self):
        result = self._call("GET", "/datacenters?limit=1")
        if not isinstance(result["items"], list):
            raise Error("away", "Cannot verify the IONOS account.")
        return {"name": self.credentials.get("user", "IONOS Cloud (token)")}

    def sign_in(self):
        self.account()
        return {"token": self.credentials}

    def _records(self):
        for dc in self._items("/datacenters"):
            place = uuid(dc["id"])
            for record in self._items("/datacenters/%s/servers" % place):
                yield place + "/" + uuid(record["id"]), record["properties"]

    def _cards(self, id):
        """(the addresses, which are on the network cards and not in the server's record; what a person has to know of them)"""
        cards = list(self._items(server_path(id) + "/nics"))
        return [ip for nic in cards for ip in nic["properties"].get("ips") or []], {} if cards else {"note": NO_CARD}

    def _addresses(self, id):
        return self._cards(id)[0]

    def servers(self):
        rows = []
        for sid, p in self._records():
            addresses, note = self._cards(sid)
            address = next(iter(addresses), "")
            rows.append({"id": sid, "name": p.get("name") or sid, "address": address, **note,
                         "label": " · ".join(filter(None, (p.get("name"), address or sid)))})
        return rows

    def _record(self, id):
        path = server_path(id)
        record = self._call("GET", path)
        if uuid(record["id"]) != id.lower().split("/")[1]:
            raise Error("away", "IONOS returned a different server.")
        return record

    def server(self, id):
        record = self._record(id)
        p = record["properties"]
        disks = [{"key": uuid(v["id"]), "name": v["properties"].get("name") or v["id"],
                  "size_gb": v["properties"]["size"]} for v in self._items(server_path(id) + "/volumes")]
        addresses, note = self._cards(id)
        return {"id": id.lower(), "name": p.get("name") or id, "addresses": addresses, **note, "state": state_of(record),
                "memory_mb": p.get("ram"), "arch": architecture(p.get("cpuFamily")), "disks": disks, "raw": record}

    def find(self, word):
        if re.fullmatch(UUID.pattern + "/" + UUID.pattern, word):
            return self.server(word)
        word = same_address(word)
        matches = [sid for sid, p in self._records() if word and (
            word in (p.get("name"), p.get("hostname")) or word in map(same_address, self._addresses(sid)))]
        if len(matches) != 1:
            raise Error("not-found", "No unique IONOS server matched.")
        return self.server(matches[0])

    def state(self, id):
        return state_of(self._record(id))

    def _available(self, id):
        record = self._record(id)
        if record.get("metadata", {}).get("state", "AVAILABLE") != "AVAILABLE":
            raise Error("busy", "The IONOS server is busy.")
        return record

    def power(self, id, on):
        if not isinstance(on, bool):
            raise Error("refused", "Specify true or false for power.")
        record = self._available(id)
        current = state_of(record)
        wanted = "on" if on else "off"
        if current == wanted:
            return
        if current not in ("on", "off"):
            raise Error("busy", "The server is between power states.")
        # start and stop refuse a Cube, suspend and resume refuse every other server.
        actions = ("resume", "suspend") if record["properties"].get("type") == "CUBE" else ("start", "stop")
        self._call("POST", server_path(id) + "/" + actions[not on])
        while True:
            state = self.state(id)
            if state == wanted:
                return
            if state == "CRASHED":
                raise Error("refused", "The server crashed during the power change.")
            self._pause()

    def boot_order(self, id, order):
        if order not in (["HDD"], ["CDROM"], ["HDD", "CDROM"], ["CDROM", "HDD"]):
            raise Error("refused", "Select HDD or CDROM as the first boot device.")
        props = self._available(id)["properties"]
        path = server_path(id)
        field, suffix = ("bootVolume", "/volumes") if order[0] == "HDD" else ("bootCdrom", "/cdroms")
        devices = [uuid(item["id"]) for item in self._items(path + suffix)]
        preferred = (props.get(field) or {}).get("id")
        if preferred not in devices:
            if len(devices) != 1:
                raise Error("refused", "Choose a unique boot device at IONOS first.")
            preferred = devices[0]
        self._call("PATCH", path, {field: {"id": preferred}})

    def _system(self, dc):
        """The newest Debian of the data center's location, as an image alias."""
        place = self._call("GET", "/datacenters/" + dc)["properties"]["location"]
        if not re.fullmatch(r"[a-z]+(/[a-z0-9]+)+", str(place)):
            raise Error("away", "IONOS gave no location of the data center.")
        aliases = self._call("GET", "/locations/" + place)["properties"].get("imageAliases") or []
        numbered = [int(m[1]) for m in (re.fullmatch(r"debian:([0-9]+)", str(a)) for a in aliases) if m]
        if numbered:
            return "debian:%d" % max(numbered)
        if "debian:latest" in aliases:
            return "debian:latest"
        raise Error("not-found", "IONOS lists no Debian image there, so nothing was erased.")

    def reinstall_ready(self, id):
        """What stops a reinstall, found before anything is made, switched off or erased. Back: (its record, its volume, the image)."""
        record = self._available(id)
        p = record["properties"]
        volumes = list(self._items(server_path(id) + "/volumes"))
        if p.get("type") == "CUBE" or any(v["properties"].get("type") == "DAS" for v in volumes):
            raise Error("not-able", "The disk of a Cube comes with the Cube, so Kiwi cannot install there. Take a vCPU or Dedicated Core server.")
        if len(volumes) != 1:
            raise Error("refused", "The server has %d volumes, so nothing was erased. Kiwi installs on a server with one." % len(volumes))
        # It is the boot device in place of a volume (bootCdrom and bootVolume exclude each other):
        # https://docs.ionos.com/golang-sdk/models/serverproperties, read 2026-12-29
        if (p.get("bootCdrom") or {}).get("id"):
            raise Error("refused", "The server starts from a CD-ROM, so nothing was erased. Choose its volume as the boot device at IONOS first.")
        if state_of(record) not in ("on", "off"):
            raise Error("busy", "The server is between power states, so nothing was erased.")
        return record, volumes[0], self._system(id.split("/")[0])

    def reinstall(self, id, start):
        # User data only goes onto a new volume: https://docs.ionos.com/cloud/compute-services/compute-engine/how-tos/boot-cloud-init
        # and VolumeProperties of its API (userData, imageAlias; DAS only together with a Cube), read 2026-12-29
        script, key = start["cloud-init"], start["public"]
        if not script or not key:
            raise Error("refused", "The start configuration is empty.")
        dc = id.split("/")[0]
        _record, old, image = self.reinstall_ready(id)
        body = {"name": old["properties"].get("name") or "kiwi", "type": old["properties"]["type"], "size": old["properties"]["size"],
                "bus": "VIRTIO", "imageAlias": image, "sshKeys": [key],
                "userData": base64.b64encode(script.encode()).decode()}
        if old["properties"].get("availabilityZone"):
            body["availabilityZone"] = old["properties"]["availabilityZone"]
        # First what can fail without a new cost: the server off.
        self.power(id, False)
        send(say="making a new volume with Debian")
        try:
            # Every step waits until IONOS has done it (_call).
            self.order_error = "Check the IONOS Cloud Console for a new volume that is attached to no server. It costs money until you delete it."
            new = uuid(self._call("POST", "/datacenters/%s/volumes" % dc, {"properties": body})["id"])
            send(made="volume " + new)
            self.order_error = "The new volume %s costs money until you delete it in the IONOS Cloud Console." % new
            self._call("POST", server_path(id) + "/volumes", {"id": new})
            self._call("PATCH", server_path(id), {"bootVolume": {"id": new}})
            self.order_error = "The old volume %s may still be there. It costs money until you delete it in the IONOS Cloud Console." % uuid(old["id"])
            # An attached volume is detached first: https://docs.ionos.com/cloud/tools-cli/subcommands/compute-engine/volume/delete, read 2026-12-29
            self._call("DELETE", server_path(id) + "/volumes/" + uuid(old["id"]))
            self._call("DELETE", "/datacenters/%s/volumes/%s" % (dc, uuid(old["id"])))
        except Error as e:
            left, self.order_error = self.order_error, None
            raise Error(e.kind, "%s %s" % (e, left)) from e
        self.order_error = None
        self.power(id, True)
        self._await_ready(id)

    def offers(self):
        places = [uuid(dc["id"]) for dc in self._items("/datacenters")]
        rows = []
        for template in self._call("GET", "/templates?depth=1")["items"]:
            p = template["properties"]
            if p.get("gpus"):
                continue  # These make GPU servers. create orders a Cube.
            rows.append({"id": uuid(template["id"]), "title": p["name"], "memory_mb": p["ram"],
                         "disk_gb": p["storageSize"], "price": None, "arch": None, "places": places})
        return rows

    def _forget(self, *names):
        self.order_error = None
        orders = self.login.get("orders", [])
        remaining = [name for name in orders if name not in names]
        if remaining != orders:
            self.login = dict(self.login, orders=remaining)
            send(token=self.login)

    def _remember(self, name, found):
        self.order_error = CHECK_ORDER
        # Kiwi saves token updates even if this process loses the reply to the order.
        orders = self.login.get("orders", [])
        if name not in orders:
            self.login = dict(self.login, orders=orders + [name])
            send(token=self.login)
        elif not found:
            self.order_error = None
            raise Error("refused", CHECK_ORDER + " If there is none, sign in again and order anew.")

    def create(self, name, offer, place, user_data="", ssh_key="", image=""):
        dc, template = uuid(place), uuid(offer)
        if not isinstance(name, str) or not name.strip():
            raise Error("refused", "Supply a name.")
        if (user_data or ssh_key) and not image:
            raise Error("refused", "User data and an SSH key need the ID of a public Linux image.")
        # A Cube comes with its own disk, which has to be in the same request. The template sets the size.
        volume = {"name": name, "type": "DAS"}
        volume.update({"image": uuid(image)} if image else {"licenceType": "LINUX"})
        if ssh_key:
            volume["sshKeys"] = [ssh_key]
        if user_data:
            volume["userData"] = base64.b64encode(user_data.encode()).decode()
        path = "/datacenters/%s/servers" % dc
        self.order_error = CHECK_ORDER
        matches = [r for r in self._items(path) if r["properties"].get("name") == name]
        self._remember(name, bool(matches))
        if len(matches) > 1:
            raise Error("refused", CHECK_ORDER)
        if matches:
            record = matches[0]
        else:
            body = {"properties": {"name": name, "templateUuid": template, "type": "CUBE"},
                    "entities": {"volumes": {"items": [{"properties": volume}]}}}
            record, location = self._call("POST", path, body, order=name)
        sid = dc + "/" + uuid(record["id"])
        send(say="Server %s is ordered. Checking whether it runs." % sid)
        if not matches:
            self._wait(location)
        self._await_ready(sid)
        return {"id": sid}

    def _await_ready(self, id):
        while True:
            record = self._record(id)
            state = (record.get("metadata") or {}).get("state")
            if state != "BUSY":
                break
            self._pause()
        if state != "AVAILABLE" or record["properties"].get("vmState") != "RUNNING":
            self.order_error = None
            raise Error("refused", "The server is not available and running, so check its state in the IONOS Cloud Console.")
        if not has_address(self._addresses(id)):
            self.order_error = None
            raise Error("busy", "The server runs without an IP address, so check its network cards in the IONOS Cloud Console.")

    def delete(self, id):
        name = self._record(id)["properties"].get("name")
        left = [uuid(v["id"]) for v in self._items(server_path(id) + "/volumes") if v["properties"].get("type") != "DAS"]
        self._call("DELETE", server_path(id) + "?deleteVolumes=false")
        self._forget(name)
        if left:
            send(say="These volumes stay at IONOS and cost money until you delete them: %s." % ", ".join(left))


def main():
    client = None
    try:
        q = json.loads(sys.stdin.readline())
        method, args = q["do"], q.get("args", {})
        if method.startswith("_") or method not in vars(Ionos):
            raise Error("not-able", "This IONOS operation is unavailable.")
        login = method == "sign_in"
        client = Ionos(args if login else q.get("token", {}), q.get("api"))
        send(ok=getattr(client, method)(**({} if login else args)))
    except Error as e:
        kind, message = e.kind, str(e)
    except (OSError, http.client.HTTPException):
        kind, message = "away", "No complete answer from IONOS."
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        kind, message = "refused", "Check the question and the IONOS response."
    else:
        return
    send(error={"kind": kind, "text": getattr(client, "order_error", None) or message})


if __name__ == "__main__":
    if hasattr(signal, "alarm"):
        signal.signal(signal.SIGALRM, expired)
        signal.alarm(TIMEOUT)
    main()
