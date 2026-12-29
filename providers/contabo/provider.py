#!/usr/bin/env python3
"""Contabo hosting provider. One question per process."""
import contextlib
from datetime import datetime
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
import uuid

BASE = "https://api.contabo.com"
PREFIX = "/v1"
COLLECTION = "/compute/instances"
AUTH = "https://auth.contabo.com"
TOKEN_PATH = "/auth/realms/contabo/protocol/openid-connect/token"
FIELDS = ("client_id", "client_secret", "username", "password")
TASK_TIMEOUT = 900
GRACE_SECONDS = 60
POLL_SECONDS = 2

# The table at "Create a new instance" in the API description. It names neither price nor memory.
PRODUCTS = [
    ("V153", "Cloud VPS 4", 100), ("V154", "Cloud VPS 6", 200), ("V155", "Cloud VPS 8", 300), ("V156", "Cloud VPS 12", 400),
    ("V157", "Cloud VPS 16", 500), ("V158", "Cloud VPS 18", 600), ("V159", "Cloud VPS Plus 4", 150),
    ("V160", "Cloud VPS Plus 6", 300), ("V161", "Cloud VPS Plus 8", 450), ("V162", "Cloud VPS Plus 12", 600),
    ("V163", "Cloud VPS Plus 16", 750), ("V164", "Cloud VPS Plus 18", 900), ("V93", "VPS 10 Storage", 300),
    ("V96", "VPS 20 Storage", 400), ("V99", "VPS 30 Storage", 1000), ("V102", "VPS 40 Storage", 1200),
    ("V105", "VPS 50 Storage", 1400), ("V8", "VDS S", 180), ("V9", "VDS M", 240), ("V10", "VDS L", 360),
    ("V11", "VDS XL", 480), ("V16", "VDS XXL", 720),
]
REGIONS = ["EU", "US-central", "US-east", "US-west", "SIN", "UK", "AUS", "JPN", "IND"]

CHECK_ORDER = "Check the Contabo Customer Control Panel for an existing order under this name, its running state and its IP address."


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
    print(json.dumps(line, allow_nan=False), flush=True)


def number(value):
    if not re.fullmatch(r"[1-9][0-9]*", str(value)):
        raise Error("refused", "Expected a positive numeric ID.")
    return str(value)


def unique(rows):
    if len(rows) != 1:
        raise Error("not-found", "No unique match. Check the name or address.")
    return rows[0]


def timeout(*_):
    raise TimeoutError()


def retry_delay(headers, attempt):
    value = headers.get("Retry-After")
    if value is not None:
        if value.isascii() and value.isdigit():
            return int(value)
        try:
            return max(0, email.utils.parsedate_to_datetime(value).timestamp() - time.time())
        except (ValueError, TypeError, OverflowError):
            pass
    return 2 ** attempt


RESCUE_LOGIN = "Log in with the SSH key this instance has at Contabo."


def sentence(raw, private):
    """The company's own sentence about a refusal, as " It said: …": message, text or a list. Nothing where it could hold a login."""
    try:
        said = json.loads(raw)
        words = said["message"] if isinstance(said["message"], list) else [said["message"]]
    except (ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError):
        return ""
    text = " ".join("".join(c if c.isprintable() else " " for c in " ".join(w for w in words if isinstance(w, str))).split())
    if any(isinstance(p, str) and p and p in text for p in private) or re.search(r"(?i)authorization\s*:|\b(bearer|basic)\s+\S{12,}", text):
        return ""
    # (a long run of characters is what we sent, or a key: never a word of the reason)
    text = re.sub(r"\S{49,}", "…", text)
    return " It said: " + (text if len(text) <= 200 else text[:199] + "…") if text else ""


class Contabo:
    def __init__(self, token, api=None):
        self.base = (api or BASE).rstrip("/")
        self.deadline = time.monotonic() + TASK_TIMEOUT
        self.auth = self.base if api else AUTH
        self.credentials = token
        self.access = None
        self.renew = 0

    def _remaining(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise Error("away", "The operation did not finish in time.")
        return left

    def _pause(self, seconds):
        if seconds >= self._remaining():
            raise Error("away", "The next check would exceed the time limit.")
        time.sleep(seconds)

    def _request(self, method, base, path, headers, data):
        # Direct connections only. Never follow a redirect, proxy or API-supplied URL.
        u = urllib.parse.urlsplit(base)
        if not u.hostname or u.username is not None or u.query or u.fragment:
            raise Error("refused", "Check the API address.")
        local = u.hostname in ("localhost", "127.0.0.1", "::1")
        seconds = min(2 if local else 60, self._remaining())
        if u.scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs()
            conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=seconds, context=context)
        elif local and u.scheme == "http":
            conn = http.client.HTTPConnection(u.hostname, u.port, timeout=seconds)
        else:
            raise Error("refused", "Use HTTPS for the API.")
        headers["x-request-id"] = str(uuid.uuid4())
        # A socket timeout alone does not bound a slow stream of bytes.
        if hasattr(signal, "setitimer"):
            signal.setitimer(signal.ITIMER_REAL, seconds)
        try:
            with contextlib.closing(conn):
                conn.request(method, u.path + path, data, headers)
                with conn.getresponse() as r:
                    # A truncated POST reply cannot confirm a refusal.
                    return r.status, r.headers, r.read() if r.status < 300 or method == "POST" else r.read(65536)
        finally:
            if hasattr(signal, "setitimer"):
                signal.setitimer(signal.ITIMER_REAL, 0)

    def _api(self, method, path, body=None, *, order=None, **query):
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body, allow_nan=False).encode()
            headers["Content-Type"] = "application/json"
        path = PREFIX + path + ("?" + urllib.parse.urlencode(query) if query else "")
        # Three attempts in all for reads. Never replay a write after an uncertain result.
        for attempt in range(3):
            headers["Authorization"] = "Bearer " + self._token()
            status, response, raw = self._request(method, self.base, path, headers, data)
            if status < 300:
                try:
                    return json.loads(raw) if raw else None
                except ValueError:
                    raise Error("away", "The API returned invalid JSON.")
            if method == "GET" and attempt < 2 and (status == 429 or status >= 500):
                self._pause(retry_delay(response, attempt))
                continue
            kind = {401: "sign-in", 404: "not-found", 409: "busy", 423: "busy", 429: "busy"}.get(status, "refused")
            if status >= 500 or status == 408:
                kind = "away"
            if order and 400 <= status < 500 and status not in (408, 409, 425, 429):
                self._forget(order)
            raise Error(kind, "The API returned HTTP %d.%s" % (status, sentence(raw, [self.access, *self.credentials.values()])))

    def _check_login(self):
        for key in FIELDS:
            value = self.credentials.get(key)
            if not isinstance(value, str) or not value.strip():
                raise Error("sign-in", "Provide all four Contabo API credentials.")

    def _token(self):
        if self.access is None or time.monotonic() >= self.renew:
            self._check_login()
            fields = {k: self.credentials[k] for k in FIELDS}
            data = urllib.parse.urlencode(dict(fields, grant_type="password")).encode()
            headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
            status, _, raw = self._request("POST", self.auth, TOKEN_PATH, headers, data)
            if status != 200:
                kind = "away" if status >= 500 else "busy" if status == 429 else "sign-in"
                raise Error(kind, "Contabo could not issue an access token.")
            reply = json.loads(raw)
            value = reply.get("access_token")
            if not isinstance(value, str) or not re.fullmatch(r"[!-~]+", value):
                raise Error("sign-in", "No usable access token from Contabo.")
            self.access = value
            # Ask for the next one shortly before this one ends. Without a lifetime it is used to the end.
            life = reply.get("expires_in")
            self.renew = time.monotonic() + max(1, life - 30) if type(life) is int else self.deadline
        return self.access

    def sign_in(self, client_id=None, client_secret=None, username=None, password=None):
        self.credentials = {"client_id": client_id, "client_secret": client_secret, "username": username, "password": password}
        self.account()
        return {"token": self.credentials}

    def account(self):
        records = self._api("GET", COLLECTION, size=1)["data"]
        if not isinstance(records, list):
            raise Error("away", "The API did not confirm read access.")
        result = {"name": self.credentials["username"]}
        if records:
            result.update(id=str(records[0]["customerId"]), tenant=records[0]["tenantId"])
        return result

    def _list(self, path, **filters):
        page, count = 1, 0
        while True:
            result = self._api("GET", path, page=page, **filters)
            rows, info = result["data"], result["_pagination"]
            if not isinstance(rows, list) or info["page"] != page:
                raise Error("away", "Invalid page in the API response.")
            yield from rows
            count += len(rows)
            if page >= info["totalPages"]:
                if count != info["totalElements"]:
                    raise Error("away", "The list changed or is incomplete. Try again.")
                break
            page += 1

    def _get(self, id):
        row = unique(self._api("GET", COLLECTION + "/" + id)["data"])
        if number(row["instanceId"]) != id:
            raise Error("away", "The API returned a different instance.")
        return row

    def _state(self, record):
        status = record["status"]
        return {"running": "on", "stopped": "off"}.get(status, status)

    def _addresses(self, record):
        # An instance that is still being set up may have no address yet.
        ips = [((record.get("ipConfig") or {}).get(family) or {}).get("ip") for family in ("v4", "v6")]
        ips.extend((item.get("v4") or {}).get("ip") for item in record.get("additionalIps") or [])
        return [ip for ip in ips if ip]

    def _network(self, record):
        """Its servers have their addresses written into them, without DHCP:
        https://help.contabo.com/en/support/solutions/articles/103000341711, read 2026-12-29. The DNS servers are the page's."""
        v4 = (record.get("ipConfig") or {}).get("v4") or {}
        if not (v4.get("ip") and v4.get("gateway") and v4.get("netmaskCidr")):
            return None
        return {"address": "%s/%d" % (v4["ip"], int(v4["netmaskCidr"])), "gateway": v4["gateway"], "dns": ["8.8.8.8", "8.8.4.4"]}

    def _describe(self, record):
        sid = number(record["instanceId"])
        size = record["diskMb"] / 1024
        return {"id": sid, "name": record.get("displayName") or record["name"], "addresses": self._addresses(record),
                "state": self._state(record), "arch": None, "memory_mb": record["ramMb"], "login": record.get("defaultUser"),
                "disks": [{"name": "primary", "size_gb": size, "key": [sid, record.get("createdDate"), size]}],
                "network": self._network(record), "raw": record}

    def servers(self):
        rows = []
        for record in self._list(COLLECTION):
            server = self._describe(record)
            address = next(iter(server["addresses"]), "")
            rows.append({"id": server["id"], "name": server["name"], "address": address, "login": server["login"],
                         "label": " · ".join(filter(None, (server["name"], address)))})
        return rows

    def server(self, id):
        return self._describe(self._get(id))

    def find(self, word):
        if re.fullmatch(r"[0-9]+", str(word)):
            return self.server(number(word))
        matches = []
        for record in self._list(COLLECTION):
            row = self._describe(record)
            if word and (word in row["addresses"] or word in (record["name"], record.get("displayName"))):
                matches.append(row["id"])
        return self.server(unique(matches))

    def _existing(self, name):
        if not isinstance(name, str) or not name.strip() or name.strip() != name:
            raise Error("refused", "Give a server name without surrounding spaces.")
        self.order_error = CHECK_ORDER
        # Finish the entire lookup before sending a single billable request.
        records = list(self._list(COLLECTION))
        if len({number(r["instanceId"]) for r in records}) != len(records):
            raise Error("away", CHECK_ORDER)
        matches = [r for r in records if not r.get("cancelDate") and name in (r["name"], r.get("displayName"))]
        if matches:
            self._remember(name, True)
            record = unique(matches)
            return {"id": number(record["instanceId"]), "name": name}

    def state(self, id):
        return self._state(self._get(id))

    def _await_ready(self, id, *on_the_way):
        while True:
            row = self._get(id)
            if row.get("cancelDate"):
                raise Error("refused", CHECK_ORDER)
            if row["status"] == "running":
                if not has_address(self._addresses(row)):
                    self.order_error = None
                    raise Error("busy", "Instance %s runs without an IP address, so check the Contabo Customer Control Panel." % id)
                return
            if row["status"] not in ("provisioning", "installing", "uninstalled", "unknown") + on_the_way:
                self.order_error = None
                raise Error("busy", "Instance %s is not running, so check the order in the Contabo Customer Control Panel." % id)
            self._pause(POLL_SECONDS)

    def _action(self, id, action, body=None):
        path = COLLECTION + "/" + id + "/actions/" + action
        receipt = unique(self._api("POST", path, body)["data"])
        # The receipt identifies the accepted command. Only the instance reports its state.
        if number(receipt["instanceId"]) != id or receipt["action"].lower() != action:
            raise Error("refused", "Contabo did not confirm the requested action.")

    def _await_state(self, id, wanted, grace=False):
        until = time.monotonic() + GRACE_SECONDS
        while True:
            state = self.state(id)
            if state == wanted:
                return True
            if state == "error":
                raise Error("refused", "The server entered an error state.")
            if grace and time.monotonic() >= until:
                if state not in ("on", "rescue"):
                    raise Error("busy", "The server is still changing state.")
                return False
            self._pause(POLL_SECONDS)

    def power(self, id, on):
        if not isinstance(on, bool):
            raise Error("refused", "Say whether to power the server on or off.")
        wanted = "on" if on else "off"
        state = self.state(id)
        # A server in the rescue system runs.
        if state == wanted or state == "rescue" and on:
            return
        if state not in ("on", "off") and not (state == "rescue" and not on):
            raise Error("busy", "The server is not ready to change power.")
        send(say="powering " + wanted)
        if on:
            self._action(id, "start")
        else:
            self._action(id, "shutdown")
            if self._await_state(id, "off", grace=True):
                return
            send(say="forcing power off")
            self._action(id, "stop")
        self._await_state(id, wanted)

    def boot_order(self, id, order):
        raise Error("not-able", "The API has no boot order operation.")

    def rescue(self, id):
        return {"active": self.state(id) == "rescue"}

    def rescue_on(self, id):
        server = self._get(id)
        entered = {"active": True, "password": None, "note": RESCUE_LOGIN}
        if server["status"] == "rescue":
            return entered
        if self._state(server) not in ("on", "off"):
            raise Error("busy", "The instance is busy.")
        keys = server.get("sshKeys")
        self._action(id, "rescue", {"sshKeys": keys} if keys else {})
        self._await_state(id, "rescue")
        return entered

    def rescue_off(self, id):
        if self.state(id) == "rescue":
            self._action(id, "restart")
            self._await_state(id, "on")

    def snapshots(self, id):
        rows = [dict(s, creationTime=s["createdDate"]) for s in self._list(COLLECTION + "/" + id + "/snapshots")
                if str(s["instanceId"]) == id]
        return sorted(rows, key=lambda row: row["creationTime"])

    def snapshot_problems(self, id, online=True):
        if not isinstance(online, bool):
            raise Error("refused", "Specify whether the snapshot is online.")
        state = self.state(id)
        if state not in ("on", "off"):
            return ["The server is busy."]
        if not online and state != "off":
            return ["Power off the server before an offline snapshot."]
        return []

    def _snapshot(self, id, name):
        return unique([s for s in self.snapshots(id) if s["name"] == name])

    def snapshot(self, id, name, description="", online=True):
        if not name.strip() or len(name.splitlines()) != 1 or name != name.strip():
            raise Error("refused", "Give the snapshot a single-line name.")
        problems = self.snapshot_problems(id, online)
        if problems:
            raise Error("busy", problems[0])
        if not re.fullmatch(r"[a-zA-Z0-9 -]{1,30}", name) or len(description) > 255:
            raise Error("refused", "Contabo takes up to 30 letters, digits, spaces and dashes as a name and 255 characters as a description.")
        body = {"name": name}
        if description:
            body["description"] = description
        self._api("POST", COLLECTION + "/" + id + "/snapshots", body)

    def _snapshot_path(self, id, snapshot):
        key = snapshot["snapshotId"]
        if key in (self.access, self.credentials["client_secret"], self.credentials["password"]):
            raise Error("refused", "Invalid snapshot identifier.")
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", key):
            raise Error("refused", "Invalid snapshot identifier.")
        return COLLECTION + "/" + id + "/snapshots/" + key

    def revert(self, id, name):
        rows = self.snapshots(id)
        snapshot = unique([s for s in rows if s["name"] == name])
        # Contabo deletes every newer snapshot with a rollback. Nobody has agreed to that yet.
        try:
            created = datetime.fromisoformat(snapshot["creationTime"])
            safe = created.tzinfo is not None and all(
                s is snapshot or datetime.fromisoformat(s["creationTime"]) < created for s in rows)
        except (ValueError, TypeError, OverflowError):
            safe = False
        if not safe:
            raise Error("refused", "Check the snapshot dates in Contabo before rollback, which deletes newer snapshots.")
        self._api("POST", self._snapshot_path(id, snapshot) + "/rollback", {})

    def delete_snapshot(self, id, name):
        self._api("DELETE", self._snapshot_path(id, self._snapshot(id, name)))

    def _system(self):
        """The ID of its newest Debian image. The list also has images with an application on them."""
        found = {}
        for image in self._list("/compute/images", standardImage="true"):
            match = re.fullmatch(r"debian[- ]?([0-9]+)(?: \((?:bullseye|bookworm|trixie|forky|duke)\))?", str(image.get("name")).strip().lower())
            if match and image.get("standardImage") is True:
                found.setdefault(int(match[1]), image["imageId"])
        if not found:
            raise Error("not-found", "Contabo lists no Debian image, so nothing was erased.")
        return found[max(found)]

    def reinstall_ready(self, id):
        """What stops a reinstall, found before anything is erased. Back: the image it takes."""
        before = self._get(id)
        if before.get("cancelDate"):
            raise Error("refused", "The instance is cancelled, so nothing was erased.")
        if self._state(before) not in ("on", "off"):
            raise Error("busy", "The instance is busy, so nothing was erased.")
        return self._system()

    def reinstall(self, id, start):
        # https://api.contabo.com/, reinstallInstance (imageId, userData, defaultUser), read 2026-12-29
        script = start["cloud-init"]
        if not script:
            raise Error("refused", "The start configuration is empty.")
        image = self.reinstall_ready(id)
        send(say="reinstalling the instance with Debian")
        reply = unique(self._api("PUT", COLLECTION + "/" + id, {"imageId": image, "userData": script, "defaultUser": "root"})["data"])
        if number(reply["instanceId"]) != id:
            raise Error("away", "Contabo did not confirm the reinstall of this instance.")
        # The status can still be the one from before, and "stopped" on the way (its description names no order of them, read
        # 2026-12-29). Kiwi checks the new system itself at its first login.
        self._pause(POLL_SECONDS)
        self._await_ready(id, "stopped")

    def offers(self):
        result = {pid: {"id": pid, "title": title, "price": None, "memory_mb": None, "disk_gb": disk, "arch": None,
                        "places": list(REGIONS)} for pid, title, disk in PRODUCTS}
        # Memory and price come only with the products that an existing instance could change to.
        excluded = set()
        for record in self._list(COLLECTION):
            path = COLLECTION + "/" + number(record["instanceId"]) + "/products/available"
            for product in self._api("GET", path)["data"]:
                pid, region = product["productId"], record["region"]
                row = result.setdefault(pid, {"id": pid, "arch": None, "places": []})
                # vsPrice can hold a discount for this one change. A new order pays the full price.
                row.update(title=product.get("frontendName") or product["name"], disk_gb=product["diskSizeGb"],
                           price=product.get("vsOriginalPrice") or product["vsPrice"], memory_mb=int(product["ramSizeGb"] * 1024))
                if product.get("locationChangeRequired"):
                    excluded.add((pid, region))
                elif region not in row["places"]:
                    row["places"].append(region)
        for pid, region in excluded:
            row = result[pid]
            row["places"] = [place for place in row["places"] if place != region]
        return [row for row in result.values() if row["places"]]

    def _forget(self, *names):
        self.order_error = None
        orders = self.credentials.get("orders", [])
        remaining = [name for name in orders if name not in names]
        if remaining != orders:
            self.credentials = dict(self.credentials, orders=remaining)
            send(token=self.credentials)

    def _remember(self, name, found):
        self.order_error = CHECK_ORDER
        # Kiwi saves token updates even if this process loses the reply to the order.
        orders = self.credentials.get("orders", [])
        if name not in orders:
            self.credentials = dict(self.credentials, orders=orders + [name])
            send(token=self.credentials)
        elif not found:
            self.order_error = None
            raise Error("refused", CHECK_ORDER + " If there is none, sign in again and order anew.")

    def create(self, name, offer, place, user_data="", ssh_key="", image=None):
        found = self._existing(name)
        if found:
            send(say="Instance %s already exists. Checking whether it runs." % found["id"])
            self._await_ready(found["id"])
            return found
        self.order_error = None
        if not all(isinstance(value, str) and value.strip() for value in (offer, place)):
            raise Error("refused", "Choose an offer and a place.")
        body = {"displayName": name, "productId": offer, "region": place, "period": 1}
        if image:
            body["imageId"] = image
        if user_data:
            body["userData"] = user_data
        if ssh_key:
            body["sshKeys"] = [int(number(ssh_key))]
        self._remember(name, False)
        server = unique(self._api("POST", COLLECTION, body, order=name)["data"])
        sid = number(server["instanceId"])
        send(say="Instance %s is ordered. Waiting until it runs." % sid)
        self._await_ready(sid)
        return {"id": sid, "name": name}

    def delete(self, id):
        record = self._get(id)
        if record.get("cancelDate"):
            return {"cancelDate": record["cancelDate"]}
        reply = self._api("POST", COLLECTION + "/" + id + "/cancel", {})
        result = unique(reply["data"])
        if number(result["instanceId"]) != id or not result.get("cancelDate"):
            raise Error("away", "Contabo did not confirm cancellation of this instance.")
        self._forget(record["name"], record.get("displayName"))
        return {"cancelDate": result["cancelDate"]}


def main():
    client = None
    try:
        q = json.loads(sys.stdin.readline())
        method, args = q["do"], q.get("args", {})
        if method.startswith("_") or method not in vars(Contabo):
            raise Error("not-able", "This provider does not have that method.")
        if "id" in args:
            args["id"] = number(args["id"])
        client = Contabo(q.get("token", {}), q.get("api"))
        if method != "sign_in":
            client._check_login()
        send(ok=getattr(client, method)(**args))
    except Error as e:
        kind, message = e.kind, str(e)
    except (OSError, http.client.HTTPException):
        kind, message = "away", "No complete reply from the API. Check the server before retrying."
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError):
        kind, message = "refused", "Check the question and the API response."
    else:
        return
    send(error={"kind": kind, "text": getattr(client, "order_error", None) or message})


if __name__ == "__main__":
    if hasattr(signal, "setitimer"):
        signal.signal(signal.SIGALRM, timeout)
    main()
