"""RiseupVPN as a VPN client's exit, with no account (`vpn-client: {vpn_provider: riseup}`).

Riseup hands every caller an anonymous client certificate, valid for about five weeks, its CA and
the list of its gateways (api.black.riseup.net; the steps of github.com/BarbossHack/RiseupVPN-OpenVPN).
The computer that renders fetches them into the fleet's secrets (secrets/riseup/<machine>.ovpn,
sealed with the other keys) and renews the certificate when fewer than RENEW_DAYS are left, or
only the last third of its life when that is shorter (due); the machine gets it as a custom
OpenVPN config. A gateway that does not answer is skipped.
"""
import contextlib
import http.client
import json
import os
import re
import socket
import ssl
import tempfile
import time
import urllib.request

from . import certs, fleetstate, util
from .util import KiwiError

API = "https://api.black.riseup.net/3"
CA = "https://black.riseup.net/ca.crt"
RENEW_DAYS = 10         # the weekly update applies at least once before it runs out
clock = time.time       # (the tests' clock)
_done = {}              # path -> what was said, once per run
_offline = []           # inside offline(): settle fetches and renews nothing


@contextlib.contextmanager
def offline():
    """Within it, settle gives the block its custom OpenVPN config as the fleet holds it and never
    asks Riseup: for what only describes the network (compliance.py) and must not touch it."""
    _offline.append(1)
    try:
        yield
    finally:
        _offline.pop()


def path_for(host):
    return "secrets/riseup/%s.ovpn" % host.name


def _get(url, accept):
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "kiwi-server"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode()


def lifetime(text):
    """(not before, not after) of the client certificate in an .ovpn's text, in seconds since the
    epoch; None without one."""
    m = re.search(r"<cert>\s*(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)", text or "", re.S)
    if not m:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:     # the certificate only: public
        f.write(m.group(1) + "\n")
        f.flush()
        try:
            got = ssl._ssl._test_decode_cert(f.name)
            return ssl.cert_time_to_seconds(got["notBefore"]), ssl.cert_time_to_seconds(got["notAfter"])
        except (ssl.SSLError, KeyError, ValueError):
            return None


def days_left(text):
    """Days until the client certificate in an .ovpn's text runs out; None without one."""
    life = lifetime(text)
    return None if life is None else (life[1] - clock()) / 86400


def due(text):
    """True when the certificate in an .ovpn's text is to be renewed: there is none, or fewer than
    RENEW_DAYS are left, and never before the last third of its life. One that lived fewer than
    RENEW_DAYS was renewed by every render, and its machine always had changes not applied yet."""
    life = lifetime(text)
    return life is None or life[1] - clock() < certs.renew_window(life[0], life[1], RENEW_DAYS)


def _answers(ip, port):
    try:
        socket.create_connection((ip, int(port)), timeout=4).close()
        return True
    except OSError:
        return False


def gateway(service, location="", proto="tcp", answers=_answers):
    """(address, port, host, location) of the first gateway with OpenVPN over `proto` there that
    answers (a TCP connect; UDP cannot be asked), or None."""
    for g in service.get("gateways") or []:
        if location and location.lower() not in (g.get("location") or "").lower():
            continue
        for t in (g.get("capabilities") or {}).get("transport") or []:
            if t.get("type") == "openvpn" and proto in (t.get("protocols") or []) and t.get("ports"):
                port = "1194" if "1194" in t["ports"] else str(t["ports"][0])  # OpenVPN's own port before 53 and 80
                if proto == "tcp" and not answers(g["ip_address"], port):
                    util.warn("riseup: %s (%s) does not answer, the next" % (g.get("host", ""), g["ip_address"]))
                    break
                return g["ip_address"], port, g.get("host", ""), g.get("location", "")
    return None


def config_text(key, cert, ca, remote, proto="tcp"):
    return "\n".join([
        "client", "dev tun", "proto %s" % proto, "nobind", "remote %s %s" % tuple(remote[:2]),
        "persist-key", "persist-tun", "keepalive 10 20", "server-poll-timeout 10",
        "cipher AES-256-GCM", "data-ciphers AES-256-GCM", "remote-cert-tls server", "verb 1",
        "<key>", key, "</key>", "<cert>", cert, "</cert>", "<ca>", ca.strip(), "</ca>", ""])


def fetch(location="", proto="tcp", get=_get, answers=_answers):
    """A new .ovpn's text and where its gateway is."""
    try:
        key_cert = get(API + "/cert", "text/html")
        ca = get(CA, "text/html")
        service = json.loads(get(API + "/config/eip-service.json", "application/json"))
    except (OSError, ValueError, http.client.HTTPException) as e:
        # the reason as a person reads it: the app shows this as a machine's first step when the
        # computer is offline ("<urlopen error [Errno 101] Network is unreachable>" before)
        why = getattr(getattr(e, "reason", None), "strerror", None) or getattr(e, "reason", None) or e
        raise KiwiError("riseup: its API does not answer (%s)" % why)
    key = re.search(r"-----BEGIN (?:RSA )?PRIVATE KEY-----.*?-----END (?:RSA )?PRIVATE KEY-----", key_cert, re.S)
    cert = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", key_cert, re.S)
    if not (key and cert and "BEGIN CERTIFICATE" in ca):
        raise KiwiError("riseup: no key, certificate or CA in its answers")
    remote = gateway(service, location, proto, answers)
    if not remote:
        raise KiwiError("riseup: no gateway answers with OpenVPN over %s%s" % (proto, " in " + location if location else ""))
    return config_text(key.group(0), cert.group(0), ca, remote, proto), remote


def ensure(full, location="", proto="tcp", get=None, answers=None):
    """The .ovpn at `full` there and not due, fetched or renewed when it is. Riseup unreachable with
    an old one still good: it stays, with a warning. What this call did ("kept", "stale", "new"),
    None when it was done once in this run already."""
    if full in _done:
        return None
    get, answers = get or _get, answers or _answers
    old = util.read_text(full) if os.path.isfile(full) else ""
    left = days_left(old)
    if left is not None and not due(old):
        _done[full] = "kept"
        return "kept"
    try:
        text, remote = fetch(location, proto, get, answers)
    except KiwiError as e:
        if left is not None and left > 0:
            util.warn("%s; the certificate in %s stays, %d days left" % (e, os.path.basename(full), left))
            _done[full] = "stale"
            return "stale"
        raise
    os.makedirs(os.path.dirname(full), mode=0o700, exist_ok=True)
    fd = os.open(full + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    util.settle(full + ".new", full)
    util.say("riseup: %s %s, gateway %s (%s)" % ("a new certificate in" if old else "a certificate in",
                                                  os.path.basename(full), remote[2], remote[3]))
    _done[full] = "new"
    return "new"


def settle(host):
    """A machine whose VPN client is Riseup's: its certificate fetched or renewed, and the block
    given to the module as the custom OpenVPN config it is."""
    raw = host.role_settings_raw or {}
    vc = raw.get("vpn-client")
    if not (isinstance(vc, dict) and vc.get("vpn_provider") == "riseup"):
        return
    vc = dict(vc)
    location = str(vc.pop("server_cities", "") or vc.pop("server_countries", "") or "")
    if str(vc.get("vpn_type") or "openvpn") != "openvpn":
        raise KiwiError("%s: vpn-client: Riseup is reached over OpenVPN only (vpn_type openvpn)" % host.name)
    rel = path_for(host)
    if not _offline and ensure(host.secrets.resolve_path(rel), location) == "new":
        # noted: the machine has it only from an apply, which the control node then starts (riseup_due)
        fleet_dir = getattr(getattr(host, "fleet", None), "dir", None)
        if fleet_dir:
            try:
                fleetstate.note_renewed(fleet_dir, host.name, clock())
            except OSError as e:
                util.warn("riseup: the new certificate of %s was not noted: %s" % (host.name, e))
    vc.update(vpn_provider="custom", vpn_type="openvpn", openvpn_config=rel)
    raw = dict(raw)
    raw["vpn-client"] = vc
    host.role_settings_raw = raw
