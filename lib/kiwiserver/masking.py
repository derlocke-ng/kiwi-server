"""What is made of a machine's settings, fit to show: its role script and its Compose file with every secret as
•••• and the name of the setting it comes from (the control page's Inspect, `kiwi-server script --masked`).

Three nets, one after the other. What the network knows is secret (the values of every setting of a secret kind,
generated ones too, the files its settings name, what the fleet file keeps under a name that sounds secret, every
value written free-form (role variables, an app's extra environment), what the secret store holds, a data disk's key
and the machine agent's key), in every form a file writes it: each found and named. Then a value given to a name that
sounds secret (PASSWORD=, token:, [privkey]= anywhere in a line). Then any long run of key material left (base64,
base32, hex, one case with digits) that is not a digest, a public key, a path or a name made of words. A Compose file
is masked as data before YAML writes it; a file the role script carries, and its post script, are never shown: their
size, and whether a secret is in them. The render works on a copy of secrets/ (private_copy): a look makes nothing.
Masking a word too many is harmless; one secret shown is not.
"""
import base64
import binascii
import contextlib
import functools
import json
import os
import re
import shutil
import tempfile
import urllib.parse

from . import compliance, util
from .util import KiwiError

DOTS = "••••"
# how short a value may be and still be looked for: one the network only guesses at (free-form, a token in a file)
# from 6 characters, anywhere; one it knows is a secret (a setting of a secret kind, under a password's name) from 3,
# as a whole word only (zan5! in a command line, never the "abc" inside another word). 1 or 2 characters would match
# every letter and digit of the file as a word of their own (a = 1)
SHORTEST = 6
SHORT_KNOWN = 3
# a name that sounds secret: its value goes, whatever it is
SECRET_NAME = re.compile(r"pass|pwd|(^|[^a-z])(pw|pin)([^a-z]|$)|secret|private|token|key$|api_?key|psk|salt|seed|cred|hash|"
                         r"auth", re.I)


# a name that says it is a password, as a word of its own (sv_password, admin_pin, DB_PASS; never passthrough): its value
# is looked for from SHORT_KNOWN characters
PASSWORD_NAME = re.compile(r"(^|[^a-z])(password|passwd|passphrase|pass|pwd|pw|pin|secret|token|psk|api_?key)s?([^a-z]|$)", re.I)


def free_form(key):
    """Whether a map of the fleet is written free-form, every value of it counting as a secret whatever its name: role
    variables, an app's extra environment (extra_env, jd_extra_env …), a game server's or a catalog game's env."""
    key = str(key)
    return key in ("variables", "env") or key.endswith("extra_env")
# NAME=value (shell, an env file, a Compose list), NAME: value (YAML), [NAME]=value (a bash array)
_ASSIGN = re.compile(r"""^(\s*(?:-\s*)?(?:export\s+|local\s+|readonly\s+)?["']?\[?)([A-Za-z_][A-Za-z0-9_.-]*)(\]?["']?\s*(?:=|:\s))(\s*)(.*)$""")
# key material: base64 (padded or not), base64url, hex; 20 characters at least
_TOKEN = re.compile(r"""[A-Za-z0-9+/_-]{20,}(?:={1,2}(?=$|[\s'",;)\]}])|(?!=))""")     # (NAME=value: no padding)
_FILE = re.compile(r"^(KS_FILES\[([^\]]+)\]=)(.*)$")
# [NAME]=value, ['NAME']='value' anywhere in a line (declare -A …=(…))
_PAIR = re.compile(r"""\[(['"]?)([A-Za-z_][A-Za-z0-9_.-]*)\1\]=('(?:[^']|'\\'')*'|"(?:[^"\\]|\\.)*"|[^\s)]+)""")


def known(fleet, host, ms):
    """{value: name} of every secret the network knows for this machine, after its render: its settings of a secret kind
    with their generated values (module.key), the files its settings name, the fleet file's own (walk: names that
    sound secret, free-form values), compliance.secret_values (the store too), its data disks' keys and its agent's
    key."""
    out = {}

    def put(value, name, least=SHORTEST):
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if isinstance(value, (str, int)) and not isinstance(value, bool) and len(str(value).strip()) >= least:
            out.setdefault(str(value).strip(), name)
    # (its own settings first: their names are the shortest, cloud.admin_password)
    for name, cfg in (getattr(host, "module_settings", None) or {}).items():
        try:
            settings = ms.get(name).settings
        except (KiwiError, KeyError, AttributeError):
            continue
        for s in settings:
            v = (cfg or {}).get(s.key) if isinstance(cfg, dict) else None
            if s.type == "secret" and v:        # (the schema says so: short ones too)
                if isinstance(v, dict):         # (one per machine: generate_each)
                    for k, x in v.items():
                        put(x, "%s.%s.%s" % (name, s.key, k), SHORT_KNOWN)
                else:
                    put(v, "%s.%s" % (name, s.key), SHORT_KNOWN)
    for key, data in (getattr(host, "module_files", None) or {}).items():
        put(data, key.replace("/", ".", 1))
    try:
        role = getattr(host, "role_settings", None) or {}
        for k, v in role.items():
            if SECRET_NAME.search(str(k)) and isinstance(v, (str, int)):
                put(v, "%s.%s" % (host.role, k), SHORT_KNOWN if PASSWORD_NAME.search(str(k)) else SHORTEST)
    except AttributeError:
        pass
    own = ("hosts.%s.%s." % (host.name, host.role), "hosts.%s." % host.name, "defaults.%s." % host.role)
    for value, where, least in walk(fleet.raw):        # (named as in its block: games.servers.doom.env.ADMIN_PIN)
        put(value, next((where[len(p):] for p in own if where.startswith(p)), where), least)
    for value, where in compliance.secret_values(fleet, {host.name: host}, ms).items():
        put(value, where.replace("%s." % host.name, "", 1) if where.startswith(host.name + ".") else where)
    from . import config, machineagent, seedline
    secrets = getattr(host, "secrets", None)
    if secrets is not None:
        for _dev, at, _fmt, _enc in config.mounts_of(host.cfg):
            try:        # (as it lies in its key file, and as it travels to the machine: in base64)
                key = secrets.derive_secret(host.hostname, "disk", at)
                put(key, "disk key %s" % at)
                put(util.b64(key), "disk key %s" % at)
            except (KiwiError, OSError, AttributeError):
                pass
    try:
        if fleet.has_seed():        # (what the machine keeps of them itself, also of an app that is switched off)
            for k, v in seedline.given(fleet, ms, host).items():
                put(v, k.partition("/")[2].replace("/", ".", 1))
    except (KiwiError, OSError, AttributeError):
        pass
    try:                            # what its apps keep in their own data, now and before (kiwi/backup/secrets, in base64)
        for name, cfg in (getattr(host, "module_settings", None) or {}).items() if fleet.has_seed() else ():
            for s in ms.get(name).settings if name in ms.modules else ():
                if getattr(s, "rotate", "") == "exec" and cfg.get(s.key):
                    for v in [str(cfg[s.key])] + fleet.older_secrets(host.hostname, name, s.key):
                        put(v, "%s.%s" % (name, s.key))
                        put(util.b64(v), "%s.%s" % (name, s.key))
    except (KiwiError, OSError, AttributeError):
        pass
    try:
        put(machineagent.key(fleet, host), "agent key")
    except (KiwiError, OSError, AttributeError):
        pass
    return out


def walk(node, path=(), free=False):
    """[(value, where, least)] of the fleet file's own: each value under a name that sounds secret (SECRET_NAME) and
    every value of a map written free-form (free_form), looked for from SHORTEST characters, from SHORT_KNOWN under a
    name that says it is a password (PASSWORD_NAME). compliance's own list stops at 8."""
    out = []
    if isinstance(node, dict):
        for k, v in node.items():
            here = path + (str(k),)
            if isinstance(v, (dict, list)):
                out += walk(v, here, free or free_form(k))
            elif isinstance(v, (str, int)) and not isinstance(v, bool) and (free or SECRET_NAME.search(str(k))):
                out.append((str(v), ".".join(here), SHORT_KNOWN if PASSWORD_NAME.search(str(k)) else SHORTEST))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            here = path + (str(i),)
            named = bool(path) and bool(SECRET_NAME.search(path[-1]))
            sure = bool(path) and bool(PASSWORD_NAME.search(path[-1]))
            if isinstance(v, (dict, list)):
                out += walk(v, here, free)
            elif isinstance(v, (str, int)) and not isinstance(v, bool) and (free or named):
                out.append((str(v), ".".join(path), SHORT_KNOWN if sure else SHORTEST))
    return [(v, w, least) for v, w, least in out if len(v.strip()) >= least]


def _named(name):
    return "%s(%s)" % (DOTS, name) if name else DOTS


def _plain_token(tok, before):
    """Whether a long run is no secret: a digest (sha256:…), a public SSH key, a path of words, a name made of words
    (kn-vpn-client, KS_ROLE_IPV6, lib64, kiwiCA), a long word (NetworkManagerWaitOnline), a number. Key material is
    random: its case changes all the time, or it is one long run of letters and digits, or of letters with fewer vowels
    than words have."""
    if re.search(r"(sha256|sha512|sha1)[:@]$", before) or re.search(r"(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp\d+) $", before):
        return True
    core = tok.rstrip("=")
    letters, digits = sum(c.isalpha() for c in core), sum(c.isdigit() for c in core)
    if not letters:
        return True
    if digits * 4 > len(core):          # hex, or digits throughout
        return False
    words = [w for w in re.split(r"[-_/+]", core) if w]
    # words between - _ / +, each with its case changing twice at most (lib64, kiwiCA, FirewallD1)
    if not all(sum(1 for a, b in zip(w, w[1:]) if a.isalpha() and b.isalpha() and a.isupper() != b.isupper()) <= 2
               for w in words):
        # its case changes as at random: key material, unless it is letters alone with upper case as rare as in
        # words written together (NetworkManagerWaitOnline)
        return not digits and not 0.25 <= sum(c.isupper() for c in core) / letters <= 0.75
    # (+ between upper and lower case, or = to fill it up: never a path's, a name's or a type's, application/xhtml+xml)
    base64 = ("+" in core and core.lower() != core and core.upper() != core) or (tok.endswith("=") and len(tok) % 4 == 0)
    if (len(words) > 1 and not base64) or len(core) < 20:
        return True
    if digits:                          # one run of a single case with digits in it (base32, a token)
        return False
    return sum(c in "aeiouAEIOU" for c in core) / letters >= 0.35    # letters alone: as many vowels as words have


EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"       # the SHA-256 of nothing at all (the role's look at a disk)
_SUMS = re.compile(r"""# (?:sum [0-9./]+|minimum)(?: [0-9a-f]{64})*\Z|"""
                   r"""\s*if \(kind != "live"\) sum\["[0-9./]+"\] = kind == "minimum" \? "[0-9a-f]{64}" : "[0-9a-f]{64}"\Z""")


def _plain(m, text):
    """Whether a match of _TOKEN is no secret. The VPN server's access rules (groups.rules) carry checksums of themselves, on lines
    that hold nothing else, and its start.sh the two of the rules it adds itself."""
    if m.group(0) == EMPTY or _plain_token(m.group(0), text[max(0, m.start() - 24):m.start()]):
        return True
    start, end = text.rfind("\n", 0, m.start()) + 1, text.find("\n", m.end())
    return bool(_SUMS.match(text[start:end if end >= 0 else len(text)]))


def _literal(value):
    """Whether a value as written is a literal: not a variable, a command, empty, a block that starts below, a switch,
    or masked already."""
    bare = value.strip().strip("'\"")
    return bool(bare) and not re.match(r"[$`(|>{\[…]|%s" % DOTS, bare) and bare not in ("null", "true", "false", "~")


def _hidden(value):
    quote = value[:1] if value[:1] in ("'", '"') else ""
    return quote + DOTS + quote


def nets(text):
    """The last two nets alone, on any text: a value given to a secret-sounding name (at a line's start, NAME=value or
    NAME: value, and anywhere as [NAME]=value), then long runs of key material."""
    out = []
    for line in text.split("\n"):
        m = _ASSIGN.match(line)
        if m and SECRET_NAME.search(m.group(2)) and _literal(m.group(5)):
            line = m.group(1) + m.group(2) + m.group(3) + m.group(4) + _hidden(m.group(5))
        line = _PAIR.sub(lambda p: p.group(0) if not (SECRET_NAME.search(p.group(2)) and _literal(p.group(3))) else
                         p.group(0)[:p.start(3) - p.start(0)] + _hidden(p.group(3)), line)
        out.append(line)
    text = "\n".join(out)

    def tok(m):
        return m.group(0) if _plain(m, text) else DOTS
    return _TOKEN.sub(tok, text)


def key_material(text):
    """The runs the last net takes as key material (what tests check ordinary files against)."""
    return [m.group(0) for m in _TOKEN.finditer(text) if not _plain(m, text)]


@functools.lru_cache(maxsize=None)
def _forms(value):
    """A secret as a file may write it: as it is, in a Compose file ($ as $$), in a shell's single quotes, in JSON (also
    ASCII only), in YAML's single quotes (' as ''), and in an address (percent-encoded)."""
    return sorted({value, value.replace("$", "$$"), value.replace("'", "'\\''"), json.dumps(value)[1:-1],
                   json.dumps(value, ensure_ascii=False)[1:-1], value.replace("'", "''"),
                   urllib.parse.quote(value, safe=""), urllib.parse.quote(value), _yaml_quoted(value)} - {""},
                  key=len, reverse=True)


def _yaml_quoted(value):
    """A string as YAML writes it in double quotes, ASCII only (ü as \\xFC): what a Compose file dumped holds."""
    import yaml
    said = yaml.safe_dump(value, default_style='"', width=1 << 20).strip()
    said = said[:-3].strip() if said.endswith("...") else said
    return said[1:-1] if len(said) > 1 and said[0] == said[-1] == '"' else ""


def mask_data(x, secrets):
    """Parsed data (a Compose file before it is written) with each string masked as mask() does, keys too. An item of a
    list that YAML read as a one-entry mapping ("- KEY=it's: geheim" in a template) shows its name alone (KEY=••••);
    an entry where a secret spans its key and its value is masked whole."""
    secrets = _ordered(secrets)

    def spans(k, v):
        joined, alone = "%s: %s" % (k, v), (str(k), str(v))
        return any(f in joined and not any(f in a for a in alone)
                   for value, _n in secrets if len(value) >= SHORTEST for f in _forms(value))
    def broken(k, _v):
        # NAME=value that YAML read as a mapping: a ": " in its value (a " #" after it cut off as a comment). What is
        # left of a secret there cannot be told from the rest: its name alone
        return "%s=%s" % (mask(k.partition("=")[0], secrets), DOTS)

    if isinstance(x, dict):
        out = {}
        for i, (k, v) in enumerate(x.items()):
            if isinstance(v, (str, int, float)) and not isinstance(v, bool) and spans(k, v):
                out["%s %d" % (DOTS, i)] = DOTS
            else:
                out[mask(k, secrets) if isinstance(k, str) else k] = mask_data(v, secrets)
        return out
    if isinstance(x, list):
        return [broken(*next(iter(v.items()))) if isinstance(v, dict) and len(v) == 1 and isinstance(next(iter(v)), str)
                and "=" in next(iter(v)) and not isinstance(next(iter(v.values())), (dict, list))
                else mask_data(v, secrets) for v in x]
    if isinstance(x, str):
        return mask(x, secrets)
    if isinstance(x, (int, float)) and not isinstance(x, bool):
        name = next((n for v, n in secrets if v == str(x)), None)
        return _named(name) if name is not None else x
    return x


def _ordered(secrets):
    """{value: name} as [(value, name)], the longest first (a list already is one: mask_data and script make it once)."""
    return secrets if isinstance(secrets, list) else sorted(secrets.items(), key=lambda kv: (-len(kv[0]), kv[0]))


def mask(text, secrets):
    """`text` with each known secret (`secrets`: {value: name}) as ••••(name), the longest first, then the nets."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    for value, name in _ordered(secrets):
        for form in _forms(value) if len(value) >= SHORT_KNOWN else ():
            if form not in text:
                continue
            if len(value) >= SHORTEST:
                text = text.replace(form, _named(name))
            else:       # (a short one as a word of its own only: never the letters inside another word)
                text = re.sub(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(form), lambda _m: _named(name), text)
    return nets(text)


_CERT = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def holds_secret(data, secrets):
    """Whether a file's content holds a known secret, or anything the nets would take (a certificate is public)."""
    text = _CERT.sub("", data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data))
    return mask(text, secrets) != text


def _size(n):
    return "%d bytes" % n if n < 1024 else "%.1f kB" % (n / 1024) if n < 1024 * 1024 else "%.1f MB" % (n / 1048576)


def script(text, secrets):
    """A role script fit to show: the files it carries (KS_FILES[…]=base64) and its post script (written by a person,
    anything may be in it) by their size only, •••• for one that holds a secret; everything else through mask()."""
    secrets = _ordered(secrets)

    def said(data):
        return "%s  # %s, with secrets" % (DOTS, _size(len(data))) if holds_secret(data, secrets) else "…  # %s" % _size(len(data))
    out = []
    for line in text.split("\n"):
        m = _FILE.match(line)
        if m:
            raw = m.group(3).strip().strip("'\"")
            try:
                data = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                data = None
            out.append(m.group(1) + (DOTS if data is None else said(data)))
            continue
        out.append(line)
    # the post script: between its function's head and the last closing brace before ks_main (roles.render_script)
    if POST_HEAD in out and 'ks_main "$@"' in out:
        start, end = out.index(POST_HEAD), len(out) - 1 - out[::-1].index('ks_main "$@"')
        close = max((i for i in range(start + 1, end) if out[i] == "}"), default=None)
        body = out[start + 1:close] if close is not None else None
        if body and body != ["    :"]:
            out[start + 1:close] = ["    " + said("\n".join(body).encode())]
    # (the files are out already: the rest is settings and code)
    return mask("\n".join(out), secrets)


POST_HEAD = "ks_post_script() {"


@contextlib.contextmanager
def private_copy(fleet_path):
    """A render that must change nothing (Inspect): the network's secrets/ copied for this process alone
    (KIWI_SECRETS_DIR), in the open store's memory, so what a render makes where it is missing (the seed, the CA, a
    machine's certificate) is made in the copy and thrown away with it. Yields a function: what was made, by its
    path under secrets/, that the network has not got. Refused while the store is closed."""
    from . import store, util as utilmod
    st = store.Store.for_fleet(fleet_path)
    if st.exists() and not st.is_open():
        raise utilmod.NamedError("store-locked", "the secret store is closed: unlock the page first")
    real = os.path.realpath(os.environ.get("KIWI_SECRETS_DIR") or os.path.join(os.path.dirname(os.path.abspath(fleet_path)), "secrets"))
    base = st.runtime() if st.exists() else (os.environ.get("XDG_RUNTIME_DIR") or os.path.dirname(real))
    utilmod.make_folder(base)
    tmp = tempfile.mkdtemp(prefix="inspect-", dir=base)
    copy = os.path.join(tmp, "secrets")
    try:
        if os.path.isdir(real):
            shutil.copytree(real, copy)
        else:
            utilmod.make_folder(copy)
        had = _files(copy)
        before = os.environ.get("KIWI_SECRETS_DIR")
        os.environ["KIWI_SECRETS_DIR"] = copy
        try:
            yield lambda: sorted(_files(copy) - had)
        finally:
            if before is None:
                os.environ.pop("KIWI_SECRETS_DIR", None)
            else:
                os.environ["KIWI_SECRETS_DIR"] = before
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _files(top):
    return {os.path.relpath(os.path.join(d, f), top) for d, _dirs, files in os.walk(top) for f in files
            if not f.startswith(".kiwi-lock")}


def made_note(made, comment="#"):
    """The line that says what a look made in its copy only: what the network has not got yet (Apply makes it)."""
    if not made:
        return ""
    shown = sorted({"/".join(p.split("/")[:3]) for p in made})
    return "%s Not made yet, shown as Apply would make it: %s\n" % (comment, ", ".join("secrets/" + p for p in shown))
