"""What a machine should run, as two pieces it fetches itself (docs/design/engine.md).

The control node keeps for each machine the folder `kiwi-stack apply DIR` reads (stack.sh, the stack's
files, host-units/, quadlets/), split in two: the **bundle**, with no secret in it, and the **secrets
bundle**, every file that holds one. Each is a tar with a checksum; the machine's agent is told the two
checksums it should run, fetches what differs and applies it (machineagent.py).

Both travel signed, and the secrets bundle encrypted, with the machine's own key: the one its reports
are signed with, which derives from the seed, so only the control node and that machine have it and a
machine installed anew has it again. OpenSSL does the work on both sides: it is on every machine.
"""
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import subprocess
import tarfile

from . import facts, roles as rolesmod, util
from .util import KiwiError

KINDS = ("plain", "secret")
NAMES = "names"         # the third kind: the network's zone (zone.py), one for every machine that answers for names
NEAR = "near"           # the fourth: a machine's neighbours at its site (near.py), sealed as its secrets bundle is
SHORTEST = 6            # a secret shorter than this is not searched for in a file's text (it would match by chance)
ITER = 10000            # PBKDF2 rounds from the machine's key to the cipher's; the key is random, not a password
WANT_AGE = 900          # seconds a "want" line counts, as an order does
WHOLE_AGENT = 2         # the agent that runs the whole role from its pieces (machineagent.SCRIPT says which it is)


def secret_values(host, ms):
    """Every secret this machine's stack was rendered with: the values of its secret settings, and the
    contents of the files its settings name (keys, VPN configs)."""
    out = set()
    for name, cfg in (getattr(host, "module_settings", None) or {}).items():
        try:
            mod = ms.get(name)
        except (KiwiError, KeyError):
            continue
        for s in mod.settings:
            if s.type == "secret" and (cfg or {}).get(s.key):
                out.add(str(cfg[s.key]).encode())
    for data in (getattr(host, "module_files", None) or {}).values():
        if data:
            out.add(data if isinstance(data, bytes) else str(data).encode())
    return out


def folder(host, role, bundle, version, whole=None):
    """{path in the folder: (bytes, mode)}: what `kiwi-stack apply DIR` reads. `whole`: the machine's role
    beside its stack (role_files), so that the folder is all a machine needs to set itself up and to follow
    a change of its own system, not only of its stack."""
    out = {}
    for rel, (content, mode) in bundle.files.items():
        out[rel] = (content if isinstance(content, bytes) else str(content).encode(), mode)
    for name, text in bundle.units.items():
        out["host-units/" + name] = (text.encode(), 0o644)
    for name, text in (getattr(bundle, "quadlets", None) or {}).items():
        out["quadlets/" + name] = (text.encode(), 0o600)
    out["stack.sh"] = (rolesmod.stack_manifest(host, role, version, bundle).encode(), 0o644)
    for rel, got in (whole or {}).items():
        if rel in out and out[rel][0] != got[0]:
            raise KiwiError("%s: its Compose project has a file %r, which is the role's place in its bundle" % (host.name, rel))
        out[rel] = got
    for rel in out:
        if rel.startswith("/") or ".." in rel.split("/"):
            raise KiwiError("%s: %r is not a path inside its Compose project's folder" % (host.name, rel))
    return out


ROLE = "role.sh"            # the machine's role: its settings and steps, reading every file from the folder
ROLE_SUM = "role.sum"       # a fingerprint of the role without its stack's files: another one, the whole role runs
AGENT = "role/agent.sh"     # the machine's agent as this release has it; it puts itself in place after a role
AGENT_KEY = "role/agent.key"
CA = "kiwi/ca/kiwiCA.crt"


def role_files(script, system, cli, lib, ca=None, agent=None, key=None):
    """The role's part of a machine's folder. `script`: its role script in the folder's form
    (roles.render_script, folder); `system`: the fingerprint of its role without the stack's own lines;
    `cli`, `lib`: kiwi-stack and its library as this release has them; `ca`: the network's CA;
    `agent`, `key`: what installs its agent, and the agent's key."""
    def raw(x):
        return x if isinstance(x, bytes) else str(x).encode()
    out = {ROLE: (raw(script), 0o600),
           rolesmod.FOLDER_CLI: (raw(cli), 0o755),
           rolesmod.FOLDER_LIB: (raw(lib), 0o644)}
    told = str(system)
    if ca:
        out[CA] = (raw(ca), 0o644)
    if agent and key:
        out[AGENT] = (raw(agent), 0o600)
        out[AGENT_KEY] = (raw(key), 0o600)
        told += " " + hashlib.sha256(raw(agent)).hexdigest()
    out[ROLE_SUM] = ((told + "\n").encode(), 0o644)
    return out


def is_secret(rel, data, mode, secrets):
    """True for a file that goes into the secrets bundle: one only root may read, or one whose text holds
    a secret of this machine. Erring this way costs nothing: both pieces land in the same folder."""
    if mode & 0o077 == 0:
        return True
    return any(len(s) >= SHORTEST and s in data for s in secrets)


def tar(files):
    """A tar.gz of {path: (bytes, mode)} that is the same bytes for the same files: sorted, no times, no owners."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as t:
        for rel in sorted(files):
            data, mode = files[rel]
            info = tarfile.TarInfo(rel)
            info.size, info.mode, info.mtime = len(data), mode, 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            t.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as z:
        z.write(raw.getvalue())
    return out.getvalue()


def make(host, role, bundle, version, ms, whole=None):
    """{"plain": bytes, "secret": bytes}: the two pieces of a machine, each a tar.gz."""
    secrets = secret_values(host, ms)
    parts = {"plain": {}, "secret": {}}
    for rel, (data, mode) in folder(host, role, bundle, version, whole).items():
        parts["secret" if is_secret(rel, data, mode, secrets) else "plain"][rel] = (data, mode)
    return {kind: tar(parts[kind]) for kind in KINDS}


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def _openssl(args, data, key_text):
    """openssl enc with the key on a pipe of its own: never on a command line, never in a file."""
    r, w = os.pipe()
    try:
        os.write(w, key_text.encode() + b"\n")
        os.close(w)
        w = None
        p = subprocess.run(["openssl", "enc"] + args + ["-aes-256-ctr", "-pbkdf2", "-md", "sha256", "-iter", str(ITER),
                                                        "-pass", "fd:%d" % r],
                           input=data, capture_output=True, pass_fds=(r,))
    except FileNotFoundError:
        raise KiwiError("openssl is not installed")
    finally:
        os.close(r)
        if w is not None:
            os.close(w)
    if p.returncode != 0:
        raise KiwiError("openssl: %s" % p.stderr.decode(errors="replace").strip()[:200])
    return p.stdout


def seal(key_text, data):
    """A secrets bundle as it travels and rests on the control node: AES-256 with a key from the machine's own."""
    return _openssl(["-e", "-salt"], data, key_text)


def unseal(key_text, blob):
    return _openssl(["-d"], blob, key_text)


def signature(key_text, blob):
    """What proves a piece comes from the control node, to this machine: an HMAC with the machine's key."""
    return hmac.new(key_text.encode(), blob, hashlib.sha256).hexdigest()


def want_signature(key_text, name, plain, secret, at, how="now", window="-"):
    """What signs the checksums a machine is told to run, how (now, or hold what restarts for the window)
    and its update window. 'want' first: no other signed line passes for it."""
    text = "want\n%s\n%s\n%s\n%s\n%s\n%s" % (name, plain, secret, at, how, window)
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def window_of(updates):
    """A machine's update window as its agent reads it: "Sun,Sat@03:30+90" (those days, from that time, for
    that many minutes), or "-" when the machine has none (updates off, or written in a way nobody can read).
    No days: every day, as its timer and Zincati take it (an agent got "-" there, and never had a window)."""
    from . import windows
    u = updates or {}
    if isinstance(u, dict) and isinstance(u.get("days"), list):
        u = dict(u, days=[str(d).capitalize() for d in u["days"]])      # ("sun" too, as it was always read here)
    if windows.problems(u) or not u.get("enabled", True):       # (the bounds validate has)
        return "-"
    return "%s@%s+%d" % (",".join(u.get("days") or DAYS), u["time"], int(u["length_minutes"]))


def _window_starts(window, now, tz, ahead=7):
    """[(start, end)] in seconds of the window's openings from the day before `now` on, through `ahead` days later."""
    import datetime
    m = re.fullmatch(r"([A-Za-z,]+)@(\d\d):(\d\d)\+(\d+)", str(window or ""))
    if not m:
        return []
    try:
        from zoneinfo import ZoneInfo
        zone = ZoneInfo(str(tz or "UTC"))
    except Exception:           # noqa: BLE001 -- a name the system does not know: UTC
        zone = datetime.timezone.utc
    days = set(m.group(1).split(","))
    today = datetime.datetime.fromtimestamp(now, zone).date()
    out = []
    for d in range(-1, ahead + 1):
        day = today + datetime.timedelta(days=d)
        if DAYS[day.weekday()] not in days:
            continue
        local = datetime.datetime(day.year, day.month, day.day, int(m.group(2)), int(m.group(3)), tzinfo=zone)
        start = local.timestamp()
        if datetime.datetime.fromtimestamp(start, zone) != local:   # a time the clocks skip in spring
            continue
        out.append((start, start + 60 * int(m.group(4))))
    return out


def window_open(window, now, tz="UTC"):
    """Is a machine's update window ("Sun,Sat@03:30+90", window_of) open at `now`, in its time zone?"""
    return any(a <= now < b for a, b in _window_starts(window, now, tz))


def window_ends(window, now, tz="UTC"):
    """When the window that is open at `now` closes (seconds), or None while it is closed."""
    return next((b for a, b in _window_starts(window, now, tz) if a <= now < b), None)


def window_next(window, now, tz="UTC"):
    """When the window opens next (seconds; `now` while it is open), or None without one."""
    for a, b in _window_starts(window, now, tz, ahead=14):      # (a week's one opening may fall into the hour skipped in spring)
        if b > now:
            return max(a, now)
    return None


def request_signature(key_text, name, when, kind):
    """What a machine signs to fetch a piece."""
    text = "pieces\n%s\n%s\n%s" % (name, when, kind)
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


def check_request(key_text, name, when, sign, kind, now):
    """None when the request is this machine's and of now; else why not."""
    try:
        t = int(when)
    except (TypeError, ValueError):
        return "no time"
    if abs(now - t) > 300:
        return "its clock and this one's are more than 5 minutes apart"
    if kind not in KINDS + (NAMES, NEAR):
        return "no such piece"
    if not util.same_mark(request_signature(key_text, name, when, kind), str(sign or "").strip().lower()):
        return "the signature is not this machine's"
    return None


_DAY = {"Mon": "Monday", "Tue": "Tuesday", "Wed": "Wednesday", "Thu": "Thursday", "Fri": "Friday", "Sat": "Saturday",
        "Sun": "Sunday"}


def window_words(window):
    """An update window as a person reads it: "Sunday from 03:30"; "" when there is none."""
    m = re.fullmatch(r"([A-Za-z,]+)@(\d\d:\d\d)\+\d+", str(window or ""))
    if not m:
        return ""
    days = [d for d in m.group(1).split(",") if d in _DAY]
    if not days:
        return ""
    if len(set(days)) == 7:
        return "every day from %s" % m.group(2)
    names = [_DAY[d] for d in days]
    return "%s from %s" % (names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1], m.group(2))


def state(sums, told):
    """How a machine stands to the pieces the control node has for it. `sums`: read_sums; `told`: said() of
    its last report. None for a machine that does not keep itself current (its report says nothing of
    pieces). Else {state, held, window, said, tries}: `failed` (the pieces it should run did not apply),
    `held` (it runs them, and services wait for its window), `current`, or `follows` (it has not got them yet)."""
    if not told or (told.get("runs") is None and not told.get("failed") and not told.get("held")
                    and not told.get("agent")):
        return None
    wants = (sums.get("plain"), sums.get("secret")) if sums else None
    # what waits, by its part (the module's name, as every list of a machine's parts names them: "kn-nginx"
    # is the part reverse-proxy); a container nobody can place keeps its own name
    parts = (sums or {}).get("parts") if isinstance((sums or {}).get("parts"), dict) else {}
    held = list(dict.fromkeys(str(parts.get(s) or s) for s in told.get("held") or []))
    # whole: its agent runs the whole role its pieces bring (WHOLE_AGENT); an older one applies its stack
    # only, and a change to the machine's own system still takes an apply there
    out = {"state": "follows", "held": held, "window": window_words((sums or {}).get("window")),
           "said": "", "tries": 0, "whole": (told.get("agent") or 0) >= WHOLE_AGENT,
           "first": told.get("runs") is None}
    failed = told.get("failed")
    if failed and wants and (failed["plain"], failed["secret"]) == wants:
        out.update(state="failed", said=failed["said"], tries=failed["tries"])
    elif wants and told.get("runs") == wants:
        out["state"] = "held" if out["held"] else "current"
    return out


# ---- kept on the control node: <dir>/<machine>/{plain,secret,sums} ------------------------------

def keep(folder_path, name, made, key_text, version, at, own="", window="-", record=None):
    """Write a machine's pieces where the control node serves them from (its RAM): the bundle as it is, the
    secrets bundle sealed. Unchanged pieces are left alone, so their files' times say since when they hold.
    `own`: a fingerprint of what the network says about this machine itself; `window`: its update window
    (window_of). Other pieces whose machine's own settings changed too are applied `now`: a person asked
    for it there. Others came as an effect (another machine's change, a module's new version, a rotated
    key): what restarts for them is held for the window, when the machine has one.
    `record`: a folder on the disk for the checksums alone (no piece, no secret): what a machine had is
    known again after the control node restarted, when its RAM is empty (7 Dec 2026, the lab: the first
    change after a restart counted as a machine's first pieces and was applied at once, not held)."""
    d = os.path.join(folder_path, name)
    os.makedirs(d, mode=0o700, exist_ok=True)
    sums = {kind: checksum(made[kind]) for kind in KINDS}
    old = read_sums(folder_path, name) or (read_sums(record, name) if record else None) or {}
    if {k: old.get(k) for k in KINDS} == sums:
        how = old.get("how") or "now"
    else:
        how = "now" if not old or old.get("own") != own or window == "-" else "hold"
    for kind in KINDS:
        if old.get(kind) == sums[kind] and os.path.isfile(os.path.join(d, kind)):
            continue
        blob = seal(key_text, made[kind]) if kind == "secret" else made[kind]
        tmp = os.path.join(d, kind + ".tmp")
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
            fh.write(blob)
        util.settle(tmp, os.path.join(d, kind))
    # (which part each container is of: the page names what waits by its part, not by its container)
    # (and the fingerprints of the role script these pieces are: a machine that runs them has what an apply
    # of that script would have given it, and the control node notes so: cli.note_runs)
    new = dict(sums, version=version, own=own, how=how, window=window, parts=dict(made.get("parts") or {}),
               print=str(made.get("print") or ""), system=str(made.get("system") or ""), data=str(made.get("data") or ""))
    for field in ("oauth_left", "oauth_running"):
        if field in made or old.get(field):
            new[field] = made.get(field) or {}
    if {k: (read_sums(folder_path, name) or {}).get(k) for k in new} != new:
        util.write_text(os.path.join(d, "sums"), json.dumps(dict(new, at=int(at))) + "\n", 0o600)
    if record and {k: (read_sums(record, name) or {}).get(k) for k in new} != new:
        os.makedirs(os.path.join(record, name), mode=0o700, exist_ok=True)
        util.write_text(os.path.join(record, name, "sums"), json.dumps(dict(new, at=int(at))) + "\n", 0o600)
    return sums


def read_sums(folder_path, name):
    """{"plain": checksum, "secret": checksum, "version", "at"} of a machine's pieces, or None."""
    try:
        got = json.loads(util.read_text(os.path.join(folder_path, name, "sums")))
    except (OSError, ValueError):
        return None
    return got if isinstance(got, dict) and all(isinstance(got.get(k), str) for k in KINDS) else None


def read(folder_path, name, kind):
    """A piece as it is served, or None."""
    if kind not in KINDS:
        return None
    try:
        with open(os.path.join(folder_path, name, kind), "rb") as fh:
            return fh.read()
    except OSError:
        return None


# ---- the network's zone (zone.py, docs/design/names.md): <dir>/zone.tsv and zone.json, beside the machines' folders
# (a machine's name has no dot) ------------------------------------------------------------------------------------

ZONE, ZONE_SUMS = "zone.tsv", "zone.json"


def names_signature(key_text, name, total, at):
    """What signs the zone a machine that answers for names is told to take: the line `names SUM AT SIGNATURE`.
    'names' first: no other signed line passes for it."""
    text = "names\n%s\n%s\n%s" % (name, total, at)
    return hmac.new(key_text.encode(), text.encode(), hashlib.sha256).hexdigest()


def keep_names(folder_path, text, takers, at):
    """Write the zone where the control node serves it from, with its checksum and the machines that fetch it.
    Unchanged: left alone. Its checksum."""
    data = text.encode()
    total = checksum(data)
    os.makedirs(folder_path, mode=0o700, exist_ok=True)
    path = os.path.join(folder_path, ZONE)
    old = read_names(folder_path) or {}
    if old.get("sum") != total or not os.path.isfile(path):
        tmp = path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
            fh.write(data)
        util.settle(tmp, path)
    new = {"sum": total, "takers": sorted(takers)}
    if {k: old.get(k) for k in new} != new:
        util.write_text(os.path.join(folder_path, ZONE_SUMS), json.dumps(dict(new, at=int(at))) + "\n", 0o600)
    return total


def read_names(folder_path):
    """{"sum", "takers", "at"} of the zone, or None."""
    try:
        got = json.loads(util.read_text(os.path.join(folder_path, ZONE_SUMS)))
    except (OSError, ValueError):
        return None
    if not isinstance(got, dict) or not isinstance(got.get("sum"), str) or not isinstance(got.get("takers"), list):
        return None
    return got


def read_zone(folder_path):
    """The zone as it is served, or None."""
    try:
        with open(os.path.join(folder_path, ZONE), "rb") as fh:
            return fh.read()
    except OSError:
        return None


def said(body):
    """What a machine's report says about its pieces: {"runs": (plain, secret) or None, "failed": {plain,
    secret, tries, said} or None, "held": [the services that restart in its window], "agent": which agent
    it is (0: one that says nothing of it, and applies its stack only), "names": the checksum of the network's
    zone it holds (a machine with a stack, agent 5 on; zone.py), or None, "near": {neighbour: "direct" or "master"},
    how it reaches the machines at its site now (agent 6 on; near.py)}."""
    out = {"runs": None, "failed": None, "held": [], "agent": 0, "names": None, "near": {}}
    body = facts.directives(body or "")
    for line in (body.decode(errors="replace") if isinstance(body, bytes) else str(body or "")).splitlines():
        parts = line.split(" ", 5)
        if parts[0] != "kiwi-engine" or len(parts) < 3:
            continue
        if parts[1] == "agent":         # which agent it is: from 2 on it runs the whole role its pieces bring
            out["agent"] = int(parts[2]) if parts[2].isdigit() else 0
        elif parts[1] == "updates-skip" and len(parts) == 3 and re.fullmatch(r"[0-9]{1,11}", parts[2]):
            out["updates_skip"] = int(parts[2])
        elif parts[1] == "names":       # the zone it holds
            out["names"] = parts[2][:64] if re.fullmatch(r"[0-9a-f]{64}", parts[2]) else None
        elif parts[1] == "near":        # a neighbour at its site, and how it is reached now
            if len(parts) > 3 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", parts[2]) and parts[3] in ("direct", "master"):
                out["near"][parts[2]] = parts[3]
        elif len(parts) < 4:
            continue
        elif parts[1] == "held":
            out["held"] = [w[:80] for w in line.split()[2:22]]
        elif parts[1] == "runs":
            out["runs"] = (parts[2][:64], parts[3][:64])
        elif parts[1] == "failed":
            out["failed"] = {"plain": parts[2][:64], "secret": parts[3][:64],
                             "tries": int(parts[4]) if len(parts) > 4 and parts[4].isdigit() else 0,
                             "said": (parts[5] if len(parts) > 5 else "")[:240]}
    return out
