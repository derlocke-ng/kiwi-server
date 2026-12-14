"""What is made of a machine's settings, fit to show: its role script and its Compose file with every secret as
•••• and the name of the setting it comes from (the control page's Inspect, `kiwi-server script --masked`).

Three nets, one after the other. What the network knows is secret (the values of every setting of a secret kind,
generated ones too, the files its settings name, what the fleet file keeps under a secret's key, what the secret
store holds, a data disk's key and the machine agent's key): each found and named. Then a line that gives a value to a
name that sounds secret (PASSWORD=, token:, [privkey]=): its value. Then any long run of key material left (base64,
hex) that is not a digest, a public key or a path. A file the role script carries is never shown at all: its size,
and whether a secret is in it. Masking a word too many is harmless; one secret shown is not.
"""
import base64
import binascii
import json
import re

from . import compliance, util
from .util import KiwiError

DOTS = "••••"
SHORTEST = 6        # a known secret shorter than this is not looked for (it would match by chance)
# a name that sounds secret: its value goes, whatever it is
SECRET_NAME = re.compile(r"pass(word|phrase|wd)?|secret|private|token|key$|psk|salt|credential|hash|auth", re.I)
# NAME=value (shell, an env file, a Compose list), NAME: value (YAML), [NAME]=value (a bash array)
_ASSIGN = re.compile(r"""^(\s*(?:-\s*)?(?:export\s+|local\s+|readonly\s+)?["']?\[?)([A-Za-z_][A-Za-z0-9_.-]*)(\]?["']?\s*(?:=|:\s))(\s*)(.*)$""")
# key material: base64 (padded or not), base64url, hex; 20 characters at least
_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_FILE = re.compile(r"^(KS_FILES\[([^\]]+)\]=)(.*)$")


def known(fleet, host, ms):
    """{value: name} of every secret the network knows for this machine, after its render: compliance.secret_values
    (the fleet file under a secret's key, its secret settings, the store), its settings of a secret kind with their
    generated values (module.key), the files its settings name, its data disks' keys and its agent's key."""
    out = {}

    def put(value, name):
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if isinstance(value, (str, int)) and not isinstance(value, bool) and len(str(value).strip()) >= SHORTEST:
            out.setdefault(str(value).strip(), name)
    # (its own settings first: their names are the shortest, cloud.admin_password)
    for name, cfg in (getattr(host, "module_settings", None) or {}).items():
        try:
            settings = ms.get(name).settings
        except (KiwiError, KeyError, AttributeError):
            continue
        for s in settings:
            v = (cfg or {}).get(s.key) if isinstance(cfg, dict) else None
            if s.type == "secret" and v:
                if isinstance(v, dict):         # (one per machine: generate_each)
                    for k, x in v.items():
                        put(x, "%s.%s.%s" % (name, s.key, k))
                else:
                    put(v, "%s.%s" % (name, s.key))
    for key, data in (getattr(host, "module_files", None) or {}).items():
        put(data, key.replace("/", ".", 1))
    try:
        role = getattr(host, "role_settings", None) or {}
        for k, v in role.items():
            if SECRET_NAME.search(str(k)) and isinstance(v, (str, int)):
                put(v, "%s.%s" % (host.role, k))
    except AttributeError:
        pass
    for value, where in compliance.secret_values(fleet, {host.name: host}, ms).items():
        put(value, where.replace("%s." % host.name, "", 1) if where.startswith(host.name + ".") else where)
    from . import config, machineagent
    secrets = getattr(host, "secrets", None)
    if secrets is not None:
        for _dev, at, _fmt, _enc in config.mounts_of(host.cfg):
            try:
                put(util.b64(secrets.derive_secret(host.hostname, "disk", at)), "disk key %s" % at)
            except (KiwiError, OSError, AttributeError):
                pass
    try:
        put(machineagent.key(fleet, host), "agent key")
    except (KiwiError, OSError, AttributeError):
        pass
    return out


def stored(fleet):
    """{value: name} of what the fleet file keeps under a secret's key and what the secret store holds, without a
    render (a machine's status, said by the machine)."""
    fleet.make_seed = False
    try:
        return {v: w for v, w in compliance.secret_values(fleet, {}, None).items() if len(v) >= SHORTEST}
    except (KiwiError, OSError, ValueError):
        return {}


def _named(name):
    return "%s(%s)" % (DOTS, name) if name else DOTS


def _plain_token(tok, before):
    """Whether a long run is no secret: a digest (sha256:…), a public SSH key, a path of words, a name made of words
    (kn-vpn-client, KS_ROLE_IPV6), a number. Key material is random: mixed case, or digits and letters throughout."""
    if re.search(r"(sha256|sha512|sha1)[:@]$", before) or re.search(r"(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp\d+) $", before):
        return True
    core = tok.rstrip("=")
    letters, digits = sum(c.isalpha() for c in core), sum(c.isdigit() for c in core)
    if not letters:
        return True
    if digits * 4 > len(core):          # hex, or digits throughout
        return False
    # words between - _ / +, each with its case changing twice at most (lib64, kiwiCA, FirewallD1): random text
    # changes it every second letter
    words = [w for w in re.split(r"[-_/+]", core) if w]
    if all(sum(1 for a, b in zip(w, w[1:]) if a.isalpha() and b.isalpha() and a.isupper() != b.isupper()) <= 2 for w in words):
        return True
    if not digits:          # one long word (NetworkManagerWaitOnline): upper case as rare as in words
        return not 0.25 <= sum(c.isupper() for c in core) / letters <= 0.75
    return False


def nets(text):
    """The last two nets alone, on any text: a value given to a secret-sounding name, then long runs of key material."""
    out = []
    for line in text.split("\n"):
        m = _ASSIGN.match(line)
        if m and SECRET_NAME.search(m.group(2)):
            value = m.group(5)
            bare = value.strip().strip("'\"")
            # a literal only: not a variable, a command, an empty value, a block that starts below, or masked already
            if bare and not re.match(r"[$`(|>{\[]|\$\(|%s" % DOTS, bare) and bare not in ("null", "true", "false", "~"):
                quote = value[:1] if value[:1] in ("'", '"') else ""
                line = m.group(1) + m.group(2) + m.group(3) + m.group(4) + quote + _named("") + quote
        out.append(line)
    text = "\n".join(out)

    def tok(m):
        return m.group(0) if _plain_token(m.group(0), text[max(0, m.start() - 24):m.start()]) else DOTS
    return _TOKEN.sub(tok, text)


def _forms(value):
    """A secret as a file may write it: as it is, in a Compose file ($ as $$), in a shell's single quotes, in JSON."""
    return sorted({value, value.replace("$", "$$"), value.replace("'", "'\\''"), json.dumps(value)[1:-1]}, key=len, reverse=True)


def mask(text, secrets):
    """`text` with each known secret (`secrets`: {value: name}) as ••••(name), the longest first, then the nets."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    for value, name in sorted(secrets.items(), key=lambda kv: (-len(kv[0]), kv[0])):
        for form in _forms(value) if len(value) >= SHORTEST else ():
            if form in text:
                text = text.replace(form, _named(name))
    return nets(text)


_CERT = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def holds_secret(data, secrets):
    """Whether a file's content holds a known secret, or anything the nets would take (a certificate is public)."""
    text = _CERT.sub("", data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data))
    return mask(text, secrets) != text


def _size(n):
    return "%d bytes" % n if n < 1024 else "%.1f kB" % (n / 1024) if n < 1024 * 1024 else "%.1f MB" % (n / 1048576)


def script(text, secrets):
    """A role script fit to show: the files it carries (KS_FILES[…]=base64) by their size only, •••• for one that
    holds a secret; everything else through mask()."""
    out = []
    for line in text.split("\n"):
        m = _FILE.match(line)
        if m:
            raw = m.group(3).strip().strip("'\"")
            try:
                data = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                data = None
            if data is None:
                out.append(m.group(1) + DOTS)
            elif holds_secret(data, secrets):
                out.append("%s%s  # %s, with secrets" % (m.group(1), DOTS, _size(len(data))))
            else:
                out.append("%s…  # %s" % (m.group(1), _size(len(data))))
            continue
        out.append(line)
    # (the files are out already: the rest is settings and code)
    return mask("\n".join(out), secrets)
