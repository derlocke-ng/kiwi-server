#!/usr/bin/env python3
"""Hetzner Cloud hosting provider. One question per process."""
import contextlib
import decimal
from datetime import datetime, timezone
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

BASE = "https://api.hetzner.cloud"
PREFIX = "/v1"
COLLECTION = "/servers"
TASK_TIMEOUT = 900
GRACE_SECONDS = 60
SYSTEM = "debian-13"           # what reinstall() starts from
POLL_SECONDS = 2

CHECK_ORDER = "Check the Hetzner Cloud Console for an existing order under this name, its running state and its IP address."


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


def same_address(value):
    """One spelling for one address. Anything else stays as it is."""
    if not isinstance(value, str):
        return value
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def retry_delay(headers, attempt):
    # RateLimit-Reset names the time when the whole hourly quota is back. One request is back after a second.
    value = headers.get("Retry-After")
    if value is not None:
        if value.isascii() and value.isdigit():
            return int(value)
        try:
            return max(0, email.utils.parsedate_to_datetime(value).timestamp() - time.time())
        except (ValueError, TypeError, OverflowError):
            pass
    return 2 ** attempt


def sentence(raw, private):
    """The company's own sentence about a refusal, as " It said: …": error.message. Nothing where it could hold a login."""
    try:
        said = json.loads(raw)
        words = [said["error"]["message"]]
    except (ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError):
        return ""
    text = " ".join("".join(c if c.isprintable() else " " for c in " ".join(w for w in words if isinstance(w, str))).split())
    if any(isinstance(p, str) and p and p in text for p in private) or re.search(r"(?i)authorization\s*:|\b(bearer|basic)\s+\S{12,}", text):
        return ""
    # (a long run of characters is what we sent, or a key: never a word of the reason)
    text = re.sub(r"\S{49,}", "…", text)
    return " It said: " + (text if len(text) <= 200 else text[:199] + "…") if text else ""


class Hetzner:
    def __init__(self, token, api=None):
        self.login = token
        self.base = (api or BASE).rstrip("/")
        self.deadline = time.monotonic() + TASK_TIMEOUT
        self.access = token.get("token")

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
        headers = {"Accept": "application/json", "Authorization": "Bearer " + self._token()}
        data = None
        if body is not None:
            data = json.dumps(body, allow_nan=False).encode()
            headers["Content-Type"] = "application/json"
        path = PREFIX + path + ("?" + urllib.parse.urlencode(query) if query else "")
        # Three attempts in all for reads. Never replay a write after an uncertain result.
        for attempt in range(3):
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
            raise Error(kind, "The API returned HTTP %d.%s" % (status, sentence(raw, [self.access])))

    def _token(self):
        if not isinstance(self.access, str) or not re.fullmatch(r"[!-~]+", self.access):
            raise Error("sign-in", "Sign in with an access token.")
        return self.access

    def sign_in(self, token=None):
        self.access = token
        self.account()
        return {"token": {"token": token}}

    def account(self):
        # The API excerpt has no identity call. Check read access even on an empty account.
        rows = self._api("GET", COLLECTION, per_page=1)["servers"]
        if not isinstance(rows, list):
            raise Error("away", "The API did not confirm read access.")
        return {"name": "Hetzner Cloud project"}

    def _list(self, path, **filters):
        page, count = 1, 0
        while True:
            result = self._api("GET", path, page=page, **filters)
            rows = result[path[1:]]
            pagination = result["meta"]["pagination"]
            if not isinstance(rows, list) or pagination.get("page", page) != page:
                raise Error("away", "Invalid page in the API response.")
            yield from rows
            count += len(rows)
            following = pagination["next_page"]
            if following is None:
                total = pagination.get("total_entries")
                if total is not None and count != total:
                    raise Error("away", "The list changed or is incomplete. Try again.")
                break
            if type(following) is not int or following != page + 1:
                raise Error("away", "Invalid next page.")
            page = following

    def _get(self, id):
        row = self._api("GET", COLLECTION + "/" + id)["server"]
        if number(row["id"]) != id:
            raise Error("away", "The API returned a different server.")
        return row

    def _state(self, record):
        status = record["status"]
        return {"running": "on", "off": "off"}.get(status, status)

    def _arch(self, plan):
        return {"x86": "AMD64", "arm": "ARM64"}.get(plan["architecture"])

    def _addresses(self, record):
        net = record.get("public_net") or {}
        ips = [(net.get("ipv4") or {}).get("ip")]
        network = (net.get("ipv6") or {}).get("ip")
        if isinstance(network, str) and network:
            # The record holds the server's /64, not an address. Hetzner's images take the first one in it.
            network = ipaddress.IPv6Interface(network)
            ips.append(str(network.network.network_address + 1 if network.network.prefixlen < 128 else network.ip))
        for network in record.get("private_net") or []:
            ips.append(network.get("ip"))
            ips.extend(network.get("alias_ips") or [])
        return [ip for ip in ips if ip]

    def _describe(self, record):
        sid = number(record["id"])
        plan = record["server_type"]
        size = record.get("primary_disk_size", plan["disk"])
        return {"id": sid, "name": record["name"], "addresses": self._addresses(record),
                "state": self._state(record), "arch": self._arch(plan), "memory_mb": int(plan["memory"] * 1024),
                "disks": [{"name": "primary", "size_gb": size, "key": [sid, record.get("created"), size]}]
                + [{"name": "volume %s" % v, "size_gb": None, "key": str(v)} for v in record.get("volumes") or []],
                "raw": record}

    def servers(self):
        rows = []
        for record in self._list(COLLECTION):
            server = self._describe(record)
            address = next(iter(server["addresses"]), "")
            rows.append({"id": server["id"], "name": server["name"], "address": address,
                         "label": " · ".join(filter(None, (server["name"], address)))})
        return rows

    def server(self, id):
        return self._describe(self._get(id))

    def find(self, word):
        if re.fullmatch(r"[0-9]+", str(word)):
            return self.server(number(word))
        matches = []
        word = same_address(word)
        for record in self._list(COLLECTION):
            row = self._describe(record)
            if word and (word in row["addresses"] or word == record["name"]):
                matches.append(row["id"])
        return self.server(unique(matches))

    def _existing(self, name):
        if not isinstance(name, str) or not name.strip() or name.strip() != name:
            raise Error("refused", "Give a server name without surrounding spaces.")
        self.order_error = CHECK_ORDER
        # Finish the entire lookup before sending a single billable request.
        records = list(self._list(COLLECTION))
        if len({number(r["id"]) for r in records}) != len(records):
            raise Error("away", CHECK_ORDER)
        matches = [number(record["id"]) for record in records if name == record["name"]]
        if matches:
            self._remember(name, True)
            return {"id": unique(matches), "name": name}

    def state(self, id):
        return self._state(self._get(id))

    def _wait(self, action):
        aid = number(action["id"])
        while action["status"] == "running":
            action = self._api("GET", "/actions/" + aid)["action"]
            if number(action["id"]) != aid:
                raise Error("away", "Unexpected action ID.")
            if action["status"] == "running":
                self._pause(POLL_SECONDS)
        if action["status"] != "success":
            raise Error("refused", "The Hetzner action failed.")

    def _await_ready(self, id):
        while True:
            row = self._get(id)
            if not row.get("locked") and row["status"] not in ("initializing", "starting"):
                if row["status"] != "running":
                    self.order_error = None
                    raise Error("refused", "Server %s is not running, so check it in the Hetzner Cloud Console." % id)
                if not has_address(self._addresses(row)):
                    self.order_error = None
                    raise Error("busy", "Server %s is running without an IP address, so check networking in the Hetzner Cloud Console." % id)
                return
            self._pause(POLL_SECONDS)

    def _action(self, id, action, body=None):
        reply = self._api("POST", "/servers/" + id + "/actions/" + action, body)
        self._wait(reply["action"])
        return reply

    def _await_state(self, id, wanted, grace=False):
        until = time.monotonic() + GRACE_SECONDS
        while True:
            state = self.state(id)
            if state == wanted:
                return True
            if state == "error":
                raise Error("refused", "The server entered an error state.")
            if grace and time.monotonic() >= until:
                if state != "on":
                    raise Error("busy", "The server is still changing state.")
                return False
            self._pause(POLL_SECONDS)

    def power(self, id, on):
        if not isinstance(on, bool):
            raise Error("refused", "Say whether to power the server on or off.")
        wanted = "on" if on else "off"
        record = self._get(id)
        if record.get("locked"):
            raise Error("busy", "The server is locked.")
        state = self._state(record)
        if state == wanted:
            return
        if state not in ("on", "off"):
            raise Error("busy", "The server is not ready to change power.")
        send(say="powering " + wanted)
        if on:
            self._action(id, "poweron")
        else:
            self._action(id, "shutdown")
            if self._await_state(id, "off", grace=True):
                return
            send(say="forcing power off")
            self._action(id, "poweroff")
        self._await_state(id, wanted)

    def boot_order(self, id, order):
        raise Error("not-able", "The API has no boot order operation.")

    # Public ISO catalogue. An ISO may have no name, in which case use its ID.
    def _iso_key(self, iso):
        return iso.get("name") or number(iso["id"])

    def stored(self):
        return [self._iso_key(iso) for iso in self._list("/isos") if iso.get("type") == "public"]

    def attach(self, id, key):
        selected = unique([k for k in self.stored() if k == key])
        self._action(id, "attach_iso", {"iso": selected})

    def attached(self, id):
        iso = self._get(id)["iso"]
        if iso is None:
            return None
        if iso.get("type") != "public":
            raise Error("not-able", "Only public ISOs are supported.")
        return self._iso_key(iso)

    def detach(self, id):
        if self.attached(id) is not None:
            self._action(id, "detach_iso")

    def upload(self, key, file, sha256=None):
        raise Error("not-able", "Hetzner Cloud cannot upload your own ISO.")

    def delete_media(self, key):
        raise Error("not-able", "The public ISO catalogue is read-only.")

    def rescue(self, id):
        return {"active": self._get(id)["rescue_enabled"]}

    def rescue_on(self, id):
        result = self._action(id, "enable_rescue", {"type": "linux64"})
        return {"active": True, "password": result.get("root_password")}

    def rescue_off(self, id):
        # The first boot into the rescue system disarms it.
        if self._get(id)["rescue_enabled"]:
            self._action(id, "disable_rescue")

    def snapshots(self, id):
        result = []
        for image in self._list("/images", type="snapshot"):
            if image["type"] != "snapshot" or str((image.get("created_from") or {}).get("id")) != id:
                continue
            # create_image has no name parameter. Keep the name on the first line.
            first, _, rest = image["description"].partition("\n")
            result.append(dict(image, name=image.get("name") or first or str(image["id"]),
                               description=image["description"] if image.get("name") else rest,
                               creationTime=image["created"]))
        return sorted(result, key=lambda row: row["creationTime"])

    def snapshot_problems(self, id, online=True):
        if not isinstance(online, bool):
            raise Error("refused", "Specify whether the snapshot is online.")
        server = self._get(id)
        state = self._state(server)
        if server.get("locked") or state not in ("on", "off"):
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
        text = name + ("\n" + description if description else "")
        self._action(id, "create_image", {"type": "snapshot", "description": text})

    def revert(self, id, name):
        image = self._snapshot(id, name)
        if image["status"] != "available":
            raise Error("busy", "The snapshot is not available.")
        self._action(id, "rebuild", {"image": number(image["id"])})

    def delete_snapshot(self, id, name):
        image = self._snapshot(id, name)
        self._api("DELETE", "/images/" + number(image["id"]))

    def reinstall_ready(self, id):
        """What stops a rebuild, found before anything is erased."""
        record = self._get(id)
        if record.get("locked"):
            raise Error("busy", "The server is locked.")
        if (record.get("protection") or {}).get("rebuild"):
            raise Error("refused", "The server is protected against a rebuild, so nothing was erased. Turn that off at Hetzner first.")
        # Either would start instead of the new system.
        if record.get("iso") is not None:
            raise Error("refused", "An ISO is attached to the server, so nothing was erased. Detach it at Hetzner first.")

    def reinstall(self, id, start):
        # https://docs.hetzner.cloud/cloud.spec.json, rebuild (image, user_data), read 2026-12-29
        script = start["cloud-init"]
        if not script or len(script.encode()) > 32768:
            raise Error("refused", "The start configuration is empty or too long.")
        self.reinstall_ready(id)
        self.rescue_off(id)
        send(say="rebuilding the server with Debian 13")
        self._action(id, "rebuild", {"image": SYSTEM, "user_data": script})
        self._await_ready(id)

    def offers(self):
        # A new server gets an IPv4 address, which Hetzner bills separately. The price here has both.
        ipv4 = {p["location"]: decimal.Decimal(p["price_monthly"]["gross"])
                for kind in self._api("GET", "/pricing")["pricing"]["primary_ips"] if kind["type"] == "ipv4" for p in kind["prices"]}
        now = datetime.now(timezone.utc)
        result = []
        for plan in self._list("/server_types"):
            places = []
            for loc in plan["locations"]:
                end = (loc.get("deprecation") or {}).get("unavailable_after")
                if loc["available"] and (end is None or datetime.fromisoformat(end) > now):
                    places.append(loc["name"])
            prices = {p["location"]: str(decimal.Decimal(p["price_monthly"]["gross"]) + ipv4[p["location"]])
                      for p in plan["prices"] if p["location"] in places and p["location"] in ipv4}
            if places:
                result.append({"id": plan["name"], "title": plan["description"], "price": prices,
                               "memory_mb": int(plan["memory"] * 1024), "disk_gb": plan["disk"],
                               "arch": self._arch(plan), "places": places})
        return result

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

    def create(self, name, offer, place, user_data="", ssh_key="", image="ubuntu-24.04"):
        found = self._existing(name)
        if found:
            send(say="Server %s already exists. Checking whether it runs." % found["id"])
            self._await_ready(found["id"])
            return found
        self.order_error = None
        if not all(isinstance(value, str) and value.strip() for value in (offer, place)):
            raise Error("refused", "Choose an offer and a place.")
        body = {"name": name, "server_type": offer, "location": place, "image": image}
        if user_data:
            body["user_data"] = user_data
        if ssh_key:
            body["ssh_keys"] = [str(ssh_key)]
        self._remember(name, False)
        reply = self._api("POST", COLLECTION, body, order=name)
        sid = number(reply["server"]["id"])
        send(say="Server %s is ordered. Waiting until it runs." % sid)
        # The power-on that follows the creation is an action of its own.
        for action in [reply.get("action"), *(reply.get("next_actions") or [])]:
            if action is not None:
                self._wait(action)
        self._await_ready(sid)
        return {"id": sid, "name": reply["server"]["name"]}

    def delete(self, id):
        name = self._get(id)["name"]
        reply = self._api("DELETE", "/servers/" + id)
        if reply and reply.get("action"):
            self._wait(reply["action"])
        self._forget(name)


def main():
    client = None
    try:
        q = json.loads(sys.stdin.readline())
        method, args = q["do"], q.get("args", {})
        if method.startswith("_") or method not in vars(Hetzner):
            raise Error("not-able", "This provider does not have that method.")
        if "id" in args:
            args["id"] = number(args["id"])
        client = Hetzner(q.get("token", {}), q.get("api"))
        if method != "sign_in":
            client._token()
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
