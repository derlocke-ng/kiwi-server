#!/usr/bin/env python3
"""Amazon EC2 and STS Query APIs. No SDK, profiles or credential discovery."""
import base64
import contextlib
import email.utils
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import signal
import ssl
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET

TIMEOUT = 900
GRACE = 120
VISIBLE = 60
# Codes that ask for patience, from the EC2 list of error codes. STS and EC2 use different words for too many requests.
THROTTLED = ("RequestLimitExceeded", "Throttling", "ThrottlingException")
BUSY = THROTTLED + ("IncorrectInstanceState", "IncorrectState", "VolumeInUse", "InvalidSnapshot.InUse", "PendingSnapshotLimitExceeded",
                    "ConcurrentSnapshotLimitExceeded", "SnapshotCreationPerVolumeRateExceeded")
ENDED = ("shutting-down", "terminated")
INSTANCE = re.compile(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})")
STREAM = "https://builds.coreos.fedoraproject.org/streams/stable.json"
AMI = re.compile(r"ami-(?:[0-9a-f]{8}|[0-9a-f]{17})")
VOLUME = re.compile(r"vol-(?:[0-9a-f]{8}|[0-9a-f]{17})")
# The intersection of the regional EC2 and STS endpoint lists in provider.yaml.
REGIONS = """
af-south-1 ap-east-1 ap-east-2 ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-south-1 ap-south-2
ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4 ap-southeast-5 ap-southeast-6 ap-southeast-7
ca-central-1 ca-west-1 eu-central-1 eu-central-2 eu-north-1 eu-south-1 eu-south-2 eu-west-1 eu-west-2
eu-west-3 il-central-1 me-central-1 me-south-1 mx-central-1 sa-east-1 sa-west-1 us-east-1 us-east-2
us-gov-east-1 us-gov-west-1 us-west-1 us-west-2
""".split()

CHECK_ORDER = "Check the EC2 console for an existing order under this name, its running state and its IP address."


def has_address(addresses):
    for value in addresses:
        if isinstance(value, str):
            with contextlib.suppress(ValueError):
                if not ipaddress.ip_address(value).is_unspecified:
                    return True
    return False


class Error(Exception):
    def __init__(self, kind, message, code=""):
        super().__init__(message)
        self.kind = kind
        self.code = code  # AWS's own word for it. It never goes into the message.


def send(**line):
    print(json.dumps(line), flush=True)


def expired(*_):
    raise Error("away", "The AWS request timed out.")


def delay(value, attempt):
    if value:
        if value.isdecimal():
            return int(value)
        try:
            return max(0, email.utils.parsedate_to_datetime(value).timestamp() - time.time())
        except (ValueError, TypeError, OverflowError):
            pass
    return 2 ** attempt


def sign(key_id, secret, region, service, headers, body, method="POST", path="/", query=""):
    """SigV4 Authorization for the exact body, canonical path and query sent on the wire."""
    fields = {k.lower(): " ".join(v.split()) for k, v in headers.items()}
    stamp = fields["x-amz-date"]
    names = ";".join(sorted(fields))
    lines = "".join("%s:%s\n" % (k, fields[k]) for k in sorted(fields))
    canonical = "\n".join((method, path, query, lines, names, hashlib.sha256(body).hexdigest()))
    parts = (stamp[:8], region, service, "aws4_request")
    scope = "/".join(parts)
    message = "\n".join(("AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()))
    key = ("AWS4" + secret).encode()
    for part in parts:
        key = hmac.digest(key, part.encode(), "sha256")
    signature = hmac.new(key, message.encode(), hashlib.sha256).hexdigest()
    return "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (key_id, scope, names, signature)


def sentence(said, private):
    """The company's own sentence about a refusal, as " It said: …". Nothing where it could hold a login."""
    text = " ".join("".join(c if c.isprintable() else " " for c in said).split())
    if any(isinstance(p, str) and p and p in text for p in private) or re.search(r"(?i)authorization\s*:|\b(bearer|basic)\s+\S{12,}", text):
        return ""
    # (a long run of characters is what we sent, or a key: never a word of the reason)
    text = re.sub(r"\S{49,}", "…", text)
    return " It said: " + (text if len(text) <= 200 else text[:199] + "…") if text else ""


class NoDTD(ET.TreeBuilder):
    def doctype(self, name, pubid, system):
        raise Error("away", "AWS returned an unexpected XML document type.")


def parse(data):
    try:
        root = ET.fromstring(data, parser=ET.XMLParser(target=NoDTD()))
    except (ET.ParseError, LookupError, ValueError):
        raise Error("away", "AWS returned unreadable XML.")
    for node in root.iter():
        node.tag = node.tag.rsplit("}", 1)[-1]
    return root


def record(node):
    """Keep Query's named fields and its ordered arrays of item elements."""
    if not len(node):
        return node.text or ""
    if node[0].tag == "item":
        return [record(child) for child in node]
    return {child.tag: record(child) for child in node}


def required(node, path):
    value = node.findtext(path)
    if not value:
        raise Error("away", "AWS omitted a required result.")
    return value


def items(node, name):
    # Missing inventory must never be treated as an empty name search before RunInstances.
    groups = node.findall(name)
    if len(groups) != 1 or (groups[0].text or "").strip() or any(child.tag != "item" for child in groups[0]):
        raise Error("away", "AWS returned an incomplete list.")
    return list(groups[0])


def error_kind(status, code):
    code = code.removeprefix("Client.")
    if status == 401 or code in ("AuthFailure", "InvalidClientTokenId", "SignatureDoesNotMatch",
                                 "ExpiredToken", "InvalidToken", "RequestExpired", "UnrecognizedClientException"):
        return "sign-in"
    if status == 404 or code.endswith(".NotFound"):
        return "not-found"
    if status in (409, 429) or code in BUSY:
        return "busy"
    return "away" if status >= 500 or status == 408 else "refused"


def instance_id(value):
    if not isinstance(value, str) or not INSTANCE.fullmatch(value):
        raise Error("refused", "Use an EC2 instance ID.")
    return value


def tag(node, key):
    return next((t.findtext("value") for t in node.findall("tagSet/item") if t.findtext("key") == key), None)


def tags(resource, pairs):
    params = {"TagSpecification.1.ResourceType": resource}
    for i, (key, value) in enumerate(pairs, 1):
        params["TagSpecification.1.Tag.%d.Key" % i] = key
        params["TagSpecification.1.Tag.%d.Value" % i] = value
    return params


def addresses(item):
    result = []
    for path in ("ipAddress", "privateIpAddress", "ipv6Address",
                 "networkInterfaceSet/item/privateIpAddressesSet/item/association/publicIp",
                 "networkInterfaceSet/item/privateIpAddressesSet/item/privateIpAddress",
                 "networkInterfaceSet/item/ipv6AddressesSet/item/ipv6Address"):
        for node in item.findall(path):
            if node.text and node.text not in result:
                result.append(node.text)
    return result


def state_of(item):
    state = required(item, "instanceState/name")
    return {"running": "on", "stopped": "off"}.get(state, state)


def arch(value):
    return {"x86_64": "AMD64", "arm64": "ARM64", "x86_64_mac": "AMD64", "arm64_mac": "ARM64"}.get(value)


def root_volume(item):
    device = item.findtext("rootDeviceName")
    for mapping in item.findall("blockDeviceMapping/item"):
        if device and mapping.findtext("deviceName") == device:
            return mapping.findtext("ebs/volumeId")


class EC2:
    def __init__(self, credentials, api=None):
        self.login = credentials
        orders = credentials.get("orders", {})
        if isinstance(orders, list):  # Earlier tokens only recorded names.
            orders = {"pending": orders}
        self.pending = orders.get("pending", [])
        self.numbers = orders.get("numbers", {})
        keys = ("region", "access_key_id", "secret_access_key", "session_token", "image_id")
        self.credentials = {k: credentials[k] for k in keys if credentials.get(k)}
        self.region = credentials.get("region")
        if (self.region not in REGIONS or not credentials.get("secret_access_key")
                or not re.fullmatch(r"[a-zA-Z0-9]+", credentials.get("access_key_id", ""))
                or any(not isinstance(v, str) or not v.isascii() or not v.isprintable() for v in self.credentials.values())):
            raise Error("sign-in", "Check the AWS keys and region.")
        self.image = self.credentials.get("image_id")
        if self.image and not AMI.fullmatch(self.image):
            raise Error("refused", "Supply a regional AMI ID or leave it empty.")
        self.api = api
        if api:
            u = urllib.parse.urlsplit(api)
            if (u.scheme not in ("http", "https") or u.hostname not in ("127.0.0.1", "::1", "localhost")
                    or u.username is not None or u.query or u.fragment or u.path not in ("", "/")):
                raise Error("refused", "The test address must be local.")
        self.deadline = time.monotonic() + TIMEOUT

    def _pause(self, seconds=3):
        if time.monotonic() + seconds >= self.deadline:
            expired()
        time.sleep(seconds)

    def _post(self, service, body):
        u = urllib.parse.urlsplit(self.api or "https://%s.%s.amazonaws.com" % (service, self.region))
        c = self.credentials
        headers = {"Host": u.netloc, "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
                   "X-Amz-Date": time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}
        if "session_token" in c:
            headers["X-Amz-Security-Token"] = c["session_token"]
        headers["Authorization"] = sign(c["access_key_id"], c["secret_access_key"], self.region, service, headers, body)
        seconds = min(30, self.deadline - time.monotonic())
        if seconds <= 0:
            expired()
        if u.scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs()
            conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=seconds, context=context)
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port, timeout=seconds)
        with contextlib.closing(conn):
            conn.request("POST", "/", body, headers)
            with conn.getresponse() as r:
                data = r.read() if r.status == 200 else r.read(65536)
                # A bounded read can return short without raising IncompleteRead.
                return r.status, r.getheader("Retry-After"), b"" if r.length else data

    def _query(self, action, *, order=None, **params):
        identity = action == "GetCallerIdentity"
        version = "2011-06-15" if identity else "2016-11-15"
        body = urllib.parse.urlencode(dict(Action=action, Version=version, **params)).encode()
        read = identity or action.startswith("Describe")
        for attempt in range(4):
            status, wait, data = self._post("sts" if identity else "ec2", body)
            code = said = ""
            if status != 200:
                with contextlib.suppress(Error):
                    refusal = parse(data)
                    code, said = refusal.findtext(".//Error/Code") or "", refusal.findtext(".//Error/Message") or ""
            if read and (status == 429 or 500 <= status < 600 or code in THROTTLED) and attempt < 3:
                self._pause(delay(wait, attempt))
                continue
            if status != 200:
                kind = error_kind(status, code)
                if identity and status == 403:
                    kind = "sign-in"
                reason = code.strip().removeprefix("Client.")
                if (order and 400 <= status < 500 and status not in (408, 409, 425, 429)
                        and reason and reason not in THROTTLED and not reason.startswith(("Idempotent", "Idempotency"))):
                    self._forget(order)
                raise Error(kind, "AWS declined the request (HTTP %d).%s" % (status, sentence(said, self.credentials.values())), code)
            root = parse(data)
            if root.tag != action + "Response":
                raise Error("away", "Unexpected AWS response.")
            return root

    def _list(self, action, group, **params):
        seen, rows = set(), []
        while True:
            page = self._query(action, **params)
            rows.extend(items(page, group))
            token = page.findtext("nextToken")
            if not token:
                return rows
            if token in seen:
                raise Error("away", "AWS repeated a page token.")
            seen.add(token)
            params["NextToken"] = token

    def account(self):
        root = self._query("GetCallerIdentity")
        return {"id": required(root, "GetCallerIdentityResult/Account"),
                "name": required(root, "GetCallerIdentityResult/Arn"),
                "user_id": required(root, "GetCallerIdentityResult/UserId")}

    def sign_in(self):
        self.account()
        return {"token": self.credentials}

    def _instances(self, **params):
        reservations = self._list("DescribeInstances", "reservationSet", **params)
        return [i for r in reservations for i in items(r, "instancesSet")]

    def _instance(self, id):
        items = self._instances(**{"InstanceId.1": instance_id(id)})
        if len(items) != 1 or items[0].findtext("instanceId") != id:
            raise Error("not-found", "EC2 did not return this instance.")
        return items[0]

    def _live(self):
        return [i for i in self._instances() if state_of(i) not in ENDED]

    def _shown(self, ask):
        """EC2 can leave out a new resource, or deny it, for a while after it made it."""
        until = time.monotonic() + VISIBLE
        while True:
            rows = []
            try:
                rows = ask()
            except Error as e:
                if e.kind != "not-found":
                    raise
            if rows or time.monotonic() >= until:
                return rows
            self._pause()

    def _await_running(self, id):
        while True:
            rows = self._shown(lambda: self._instances(**{"InstanceId.1": id}))
            if not rows:
                raise Error("away", "Instance %s is ordered but EC2 does not show it yet." % id)
            if len(rows) != 1 or rows[0].findtext("instanceId") != id:
                raise Error("away", CHECK_ORDER)
            state = required(rows[0], "instanceState/name")
            if state == "running":
                if not has_address(addresses(rows[0])):
                    self.order_error = None
                    raise Error("busy", "Instance %s runs without an IP address, so check networking in the EC2 console." % id)
                return
            if state != "pending":
                self.order_error = None
                raise Error("refused", "Instance %s is not running, so check its state in the EC2 console." % id)
            self._pause()

    def servers(self):
        rows = []
        for item in self._live():
            sid = instance_id(required(item, "instanceId"))
            name = tag(item, "Name")
            address = next(iter(addresses(item)), "")
            rows.append({"id": sid, "name": name or sid, "address": address,
                         "label": " · ".join(filter(None, (name, sid, address)))})
        return rows

    def find(self, word):
        if INSTANCE.fullmatch(word):
            return self.server(word)
        matches = [i for i in self._live() if word and word in (tag(i, "Name"), i.findtext("dnsName"),
                                                                i.findtext("privateDnsName"), *addresses(i))]
        if len(matches) != 1:
            raise Error("not-found", "No unique EC2 instance matched.")
        return self._details(matches[0])

    def server(self, id):
        return self._details(self._instance(id))

    def _details(self, item):
        sid = instance_id(required(item, "instanceId"))
        typ = required(item, "instanceType")
        types = self._list("DescribeInstanceTypes", "instanceTypeSet", **{"InstanceType.1": typ})
        if len(types) != 1 or types[0].findtext("instanceType") != typ:
            raise Error("away", "EC2 did not identify this instance type.")
        memory = int(required(types[0], "memoryInfo/sizeInMiB"))
        mappings = [(required(d, "deviceName"), required(d, "ebs/volumeId"))
                    for d in item.findall("blockDeviceMapping/item") if d.find("ebs") is not None]
        disks = []
        if mappings:
            params = {"VolumeId.%d" % i: vol for i, (_, vol) in enumerate(mappings, 1)}
            volumes = self._list("DescribeVolumes", "volumeSet", **params)
            sizes = {required(v, "volumeId"): int(required(v, "size")) for v in volumes}
            disks = [{"name": device, "key": vol, "size_gb": sizes[vol]} for device, vol in mappings]
        return {"id": sid, "name": tag(item, "Name") or sid, "state": state_of(item), "addresses": addresses(item),
                "memory_mb": memory, "arch": arch(item.findtext("architecture")), "disks": disks, "raw": record(item)}

    def state(self, id):
        return state_of(self._instance(id))

    def _change_power(self, id, on, **options):
        response = self._query("StartInstances" if on else "StopInstances", **{"InstanceId.1": id}, **options)
        changes = items(response, "instancesSet")
        if len(changes) != 1 or changes[0].findtext("instanceId") != id:
            raise Error("away", "EC2 did not confirm the requested instance.")
        expected = ("pending", "running") if on else ("stopping", "stopped")
        if required(changes[0], "currentState/name") not in expected:
            raise Error("refused", "EC2 did not accept the requested power change.")

    def power(self, id, on):
        if not isinstance(on, bool):
            raise Error("refused", "Specify true or false for power.")
        current = self.state(id)
        wanted = "on" if on else "off"
        if current == wanted:
            return
        if current not in ("on", "off"):
            raise Error("busy", "The instance is between power states.")
        self._change_power(id, on)
        send(say="Waiting for EC2 to change power state.")
        grace = time.monotonic() + GRACE
        forced = False
        while True:
            state = self.state(id)
            if state == wanted:
                return
            if state not in (current, "pending" if on else "stopping"):
                raise Error("refused", "The EC2 power change failed.")
            if not on and state == "stopping" and not forced and time.monotonic() >= grace:
                send(say="EC2 is still stopping. Requesting a forced stop.")
                self._change_power(id, False, Force="true")
                forced = True
            self._pause()

    def boot_order(self, id, order):
        # There is no EC2 boot-order setter. Only confirm an existing disk boot.
        if order != ["HDD"] or not root_volume(self._instance(id)):
            raise Error("refused", "EC2 only supports its existing root disk here.")

    def offers(self):
        rows = []
        image_arch = size = None
        if self.image:
            images = self._list("DescribeImages", "imagesSet", **{"ImageId.1": self.image})
            if len(images) != 1 or images[0].findtext("imageId") != self.image:
                raise Error("not-found", "Check the AMI for this region.")
            image = images[0]
            image_arch = required(image, "architecture")
            for mapping in image.findall("blockDeviceMapping/item"):
                if mapping.findtext("deviceName") == image.findtext("rootDeviceName") and mapping.findtext("ebs/volumeSize"):
                    size = int(mapping.findtext("ebs/volumeSize"))
        for item in self._list("DescribeInstanceTypes", "instanceTypeSet"):
            typ = required(item, "instanceType")
            supported = [a.text for a in item.findall("processorInfo/supportedArchitectures/item")]
            uses = [u.text for u in item.findall("supportedUsageClasses/item")]
            # A Mac needs a Dedicated Host, and some types are sold in Capacity Blocks only.
            if uses and "on-demand" not in uses or supported and all(a.endswith("_mac") for a in supported):
                continue
            if image_arch and image_arch not in supported:
                continue
            cpu = image_arch or next((a for a in supported if arch(a)), None)
            rows.append({"id": typ, "title": typ, "memory_mb": int(required(item, "memoryInfo/sizeInMiB")),
                         "disk_gb": size, "price": None, "arch": arch(cpu), "places": [self.region]})
        return rows

    def _save_orders(self):
        # Kiwi saves token updates even if this process loses the reply to the order.
        self.login = dict(self.login, orders={"pending": self.pending, "numbers": self.numbers})
        send(token=self.login)

    def _forget(self, name):
        self.order_error = None
        self.pending = [n for n in self.pending if n != name]
        self._save_orders()

    def _remember(self, name, found):
        self.order_error = CHECK_ORDER
        if name not in self.pending:
            self.pending = self.pending + [name]
            self._save_orders()
        elif not found:
            self.order_error = None
            raise Error("refused", CHECK_ORDER + " If there is none, sign in again and order anew.")

    def _client_token(self, name):
        number = self.numbers.get(name, 0)
        prefix = "kiwi/" if not number else "kiwi/%d/" % number
        return hashlib.sha256((prefix + self.region + "/" + name).encode()).hexdigest()

    def _matches(self, item, name, token):
        # An earlier termination can remain visible even after ordering a replacement.
        return (item.findtext("clientToken") == token or
                (tag(item, "Name") == name and (not self.numbers.get(name) or state_of(item) not in ENDED)))

    def create(self, name, offer, place, user_data="", ssh_key=""):
        if (not isinstance(name, str) or not name.strip() or place != self.region
                or not re.fullmatch(r"[a-z0-9-]+\.[a-z0-9-]+", offer)):
            raise Error("refused", "Supply a name, instance type and the signed-in region.")
        token = self._client_token(name)
        self.order_error = CHECK_ORDER
        known = self._instances()
        if len({instance_id(required(i, "instanceId")) for i in known}) != len(known):
            raise Error("away", CHECK_ORDER)
        matches = [i for i in known if self._matches(i, name, token)]
        if matches:
            self._remember(name, True)
            if len(matches) != 1 or tag(matches[0], "Name") != name:
                raise Error("refused", CHECK_ORDER)
            item = matches[0]
        else:
            self.order_error = None
            if not self.image:
                raise Error("refused", "Select an AMI when signing in before creating an instance.")
            params = tags("instance", [("Name", name)])
            if user_data:
                params["UserData"] = base64.b64encode(user_data.encode()).decode()
            if ssh_key:
                params["KeyName"] = ssh_key
            self._remember(name, False)
            result = self._query("RunInstances", order=name, ClientToken=token, MinCount=1, MaxCount=1,
                                 ImageId=self.image, InstanceType=offer, **params)
            item, = items(result, "instancesSet")
        sid = instance_id(required(item, "instanceId"))
        send(say="Instance %s is ordered. Checking whether it runs." % sid)
        if item.findtext("instanceState/name") in ENDED:
            self.order_error = None
            raise Error("refused", "Instance %s has ended, so check its launch history in the EC2 console." % sid)
        self._await_running(sid)
        return {"id": sid}

    def delete(self, id):
        item = self._instance(id)
        name = tag(item, "Name")
        root = root_volume(item)
        for disk in item.findall("blockDeviceMapping/item/ebs"):
            if disk.findtext("status") == "detached" or disk.findtext("deleteOnTermination") == "false":
                continue
            volume = required(disk, "volumeId")
            if volume != root:
                if not VOLUME.fullmatch(volume):
                    raise Error("refused", "EC2 did not identify the attached volume.")
                raise Error("refused", "Check DeleteOnTermination for volume %s in the EC2 console before terminating." % volume)
        result = self._query("TerminateInstances", **{"InstanceId.1": id})
        if required(result, "instancesSet/item/instanceId") != id:
            raise Error("away", "EC2 did not confirm termination for this instance.")
        if name and self._matches(item, name, self._client_token(name)):
            self.numbers = {**self.numbers, name: self.numbers.get(name, 0) + 1}
            self._forget(name)

    def _system(self, architecture):
        """Fedora's own CoreOS image for this region, as its list of the current release names it."""
        u = urllib.parse.urlsplit(self.api or STREAM)
        seconds = max(1, min(30, self.deadline - time.monotonic()))
        if u.scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs()
            conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=seconds, context=context)
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port, timeout=seconds)
        with contextlib.closing(conn):
            conn.request("GET", urllib.parse.urlsplit(STREAM).path)
            with conn.getresponse() as r:
                if r.status != 200:
                    raise Error("away", "Fedora's list of images did not answer (HTTP %d), so nothing was erased." % r.status)
                stream = json.loads(r.read(4 << 20))
        regions = stream["architectures"][architecture]["images"]["aws"]["regions"]
        image = (regions.get(self.region) or {}).get("image")
        if not image or not AMI.fullmatch(image):
            raise Error("not-found", "Fedora has no CoreOS image in the region %s, so nothing was erased." % self.region)
        return image

    def _replace_root(self, id, image):
        response = self._query("CreateReplaceRootVolumeTask", InstanceId=id, ImageId=image, DeleteReplacedRootVolume="true")
        task = required(response, "replaceRootVolumeTask/replaceRootVolumeTaskId")
        while True:
            rows = self._shown(lambda: self._list("DescribeReplaceRootVolumeTasks", "replaceRootVolumeTaskSet",
                                                  **{"ReplaceRootVolumeTaskId.1": task}))
            if len(rows) != 1 or rows[0].findtext("replaceRootVolumeTaskId") != task:
                raise Error("away", "EC2 did not return the root volume task.")
            state = required(rows[0], "taskState")
            if state == "succeeded":
                return
            if state not in ("pending", "in-progress"):
                raise Error("refused", "EC2 failed to replace the root volume.")
            self._pause()

    def reinstall_ready(self, id):
        """What stops a reinstall, found before anything is stopped or erased. Back: the image it takes."""
        # https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html and user-data.html, read 2026-12-29: user data changes
        # only while the instance is stopped, and its root volume is replaced only while it runs. The new volume is never smaller than
        # the one before. The system before starts once more: cloud-init runs a script from user data only at an instance's first launch.
        item = self._instance(id)
        if not VOLUME.fullmatch(root_volume(item) or ""):
            raise Error("refused", "The instance has no EBS root volume, so nothing was erased. Kiwi needs one.")
        if state_of(item) not in ("on", "off"):
            raise Error("busy", "The instance is between power states, so nothing was erased.")
        # An address of Amazon's pool changes at every stop, and the install stops the instance twice.
        owner = item.findtext("networkInterfaceSet/item/association/ipOwnerId")
        if not owner or owner == "amazon":
            raise Error("refused", "The instance has no Elastic IP address, so nothing was erased. Its address would change at every stop.")
        answer = self._query("DescribeInstanceAttribute", InstanceId=id, Attribute="instanceInitiatedShutdownBehavior")
        if answer.findtext("instanceInitiatedShutdownBehavior/value") != "stop":
            raise Error("refused", "Amazon would delete the instance when it shuts down, so nothing was erased. Set its shutdown behavior to Stop.")
        return self._system({"AMD64": "x86_64", "ARM64": "aarch64"}.get(arch(item.findtext("architecture"))))

    def reinstall(self, id, start):
        config = start["ignition"]
        if not config or len(config.encode()) > 16384:
            raise Error("refused", "The start configuration is empty or too long.")
        image = self.reinstall_ready(id)
        self.power(id, False)
        self._query("ModifyInstanceAttribute", InstanceId=id, **{"UserData.Value": base64.b64encode(config.encode()).decode()})
        self.power(id, True)
        send(say="replacing the root volume with Fedora CoreOS")
        self._replace_root(id, image)
        self._await_running(id)

    def snapshots(self, id):
        params = {"Owner.1": "self", "Filter.1.Name": "tag:kiwi:instance", "Filter.1.Value.1": instance_id(id)}
        rows = []
        for snap in self._list("DescribeSnapshots", "snapshotSet", **params):
            if tag(snap, "kiwi:instance") == id:
                rows.append({"id": required(snap, "snapshotId"), "name": tag(snap, "Name"),
                             "description": snap.findtext("description", ""), "creationTime": snap.findtext("startTime", ""),
                             "state": required(snap, "status")})
        return sorted(rows, key=lambda row: row["creationTime"])

    def _problems(self, item, online):
        if not isinstance(online, bool):
            raise Error("refused", "Specify true or false for online.")
        problems = []
        if not root_volume(item):
            problems.append("An EBS root volume is required.")
        state = state_of(item)
        if state not in ("on", "off"):
            problems.append("Wait for the instance to finish changing state.")
        elif not online and state != "off":
            problems.append("Stop the instance before taking an offline snapshot.")
        return problems

    def snapshot_problems(self, id, online):
        return self._problems(self._instance(id), online)

    def snapshot(self, id, name, description="", online=True):
        item = self._instance(id)
        problems = self._problems(item, online)
        if problems:
            raise Error("refused", problems[0])
        if not name.strip() or any(row["name"] == name for row in self.snapshots(id)):
            raise Error("refused", "Choose a new snapshot name.")
        params = tags("snapshot", [("Name", name), ("kiwi:instance", id)])
        if description:
            params["Description"] = description
        created = self._query("CreateSnapshot", VolumeId=root_volume(item), **params)
        sid = required(created, "snapshotId")
        send(say="Waiting for the EBS snapshot.")
        while True:
            rows = self._shown(lambda: self._list("DescribeSnapshots", "snapshotSet", **{"SnapshotId.1": sid, "Owner.1": "self"}))
            if len(rows) != 1 or rows[0].findtext("snapshotId") != sid:
                raise Error("away", "EC2 did not confirm the new snapshot.")
            status = required(rows[0], "status")
            if status == "completed":
                return
            if status != "pending":
                raise Error("refused", "The EBS snapshot failed.")
            self._pause()

    def _named(self, id, name):
        matches = [row for row in self.snapshots(id) if name and row["name"] == name]
        if len(matches) != 1:
            raise Error("not-found", "No unique snapshot matched this instance.")
        return matches[0]

    def revert(self, id, name):
        item = self._instance(id)
        if state_of(item) != "on" or not root_volume(item):
            raise Error("refused", "Root replacement requires a running EBS-backed instance.")
        if not VOLUME.fullmatch(root_volume(item)):
            raise Error("refused", "EC2 did not identify the root volume.")
        snap = self._named(id, name)
        if snap["state"] != "completed":
            raise Error("busy", "The snapshot is not ready.")
        response = self._query("CreateReplaceRootVolumeTask", InstanceId=id, SnapshotId=snap["id"],
                               DeleteReplacedRootVolume="false")
        task = required(response, "replaceRootVolumeTask/replaceRootVolumeTaskId")
        send(say="Waiting for the EC2 root volume replacement.")
        while True:
            rows = self._shown(lambda: self._list("DescribeReplaceRootVolumeTasks", "replaceRootVolumeTaskSet",
                                                  **{"ReplaceRootVolumeTaskId.1": task}))
            if len(rows) != 1 or rows[0].findtext("replaceRootVolumeTaskId") != task:
                raise Error("away", "EC2 did not return the root volume task.")
            state = required(rows[0], "taskState")
            if state == "succeeded":
                send(say="The old root volume %s stays and costs money until you delete it." % root_volume(item))
                return
            if state not in ("pending", "in-progress"):
                raise Error("refused", "EC2 failed to replace the root volume.")
            self._pause()

    def delete_snapshot(self, id, name):
        result = self._query("DeleteSnapshot", SnapshotId=self._named(id, name)["id"])
        if result.findtext("return") != "true":
            raise Error("refused", "EC2 did not remove the snapshot.")


def main():
    client = None
    try:
        q = json.loads(sys.stdin.readline())
        method, args = q["do"], q.get("args", {})
        if method.startswith("_") or method not in vars(EC2):
            raise Error("not-able", "This EC2 operation is unavailable.")
        login = method == "sign_in"
        client = EC2(args if login else q.get("token", {}), q.get("api"))
        send(ok=getattr(client, method)(**({} if login else args)))
    except Error as e:
        kind, message = e.kind, str(e)
    except (OSError, http.client.HTTPException):
        kind, message = "away", "No complete answer from AWS."
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        kind, message = "refused", "Check the question and the AWS response."
    else:
        return
    send(error={"kind": kind, "text": getattr(client, "order_error", None) or message})


if __name__ == "__main__":
    if hasattr(signal, "alarm"):
        signal.signal(signal.SIGALRM, expired)
        signal.alarm(TIMEOUT)
    main()
