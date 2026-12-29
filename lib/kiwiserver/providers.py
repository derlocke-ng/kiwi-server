"""One class per hosting provider. Only a login's file name crosses the boundary.
The registry holds no sessions: two networks may use the same provider at once.

netcup is built in. The others are plug-ins: folders of the repository kiwi-providers, which this tree carries in
providers/ at one reviewed commit (VENDORED, tools/vendor.sh). None is ever fetched while kiwi-server runs."""
import copy
import errno
import functools
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

from . import netcup, util
from .util import KiwiError


class Provider:
    id = ""             # the word in the fleet file and on the command line
    name = ""           # how people call it
    can = ()
    numeric_ids = False
    list_fields = ("id", "name", "address", "label")
    login_lasts = ""
    fields = ()         # what a person types to sign in: ({key, title, secret, help}, …). None: a page and a code in the browser
    untested = False    # nobody has tried it with an account yet: said beside its name everywhere
    iso = None          # how an ISO of one's own gets there, where Kiwi does not install: {way, how, cost}. An empty way: it takes none

    def is_id(self, word):
        # A provider with text ids that also accepts nicknames can say how to tell them apart.
        return not self.numeric_ids or word.isdecimal()

    def number(self, word):
        return netcup.server_id(word) if self.numeric_ids else word

    def public(self, value):
        return value

    def listed(self):
        return self.servers()

    def token_file(self):
        """Where a fleet keeps this provider's login, below the fleet's directory."""
        return os.path.join("secrets", "%s.token" % self.id)

    def sign_in(self, code=None):
        """First {show, code}, then {token} with the path of the saved login."""
        raise NotImplementedError

    def sign_in_with(self, keys):
        """The login of a provider with `fields`: {key: text}, checked there and saved."""
        raise NotImplementedError

    def account(self):
        raise NotImplementedError

    def servers(self):
        """[{id, name, address, label}] of the servers the signed-in account has."""
        raise NotImplementedError

    def server(self, sid):
        raise NotImplementedError

    def find(self, word):
        raise NotImplementedError

    def disks(self, sid):
        raise NotImplementedError

    def format_disk(self, sid, name):
        raise NotImplementedError

    def state(self, sid):
        raise NotImplementedError

    def power(self, sid, on):
        raise NotImplementedError

    def power_back(self, sid):
        if netcup.never():
            protect({"id": sid})
            before(None, self, sid)
        self.power(sid, True)

    def boot_order(self, sid, order):
        raise NotImplementedError

    def upload(self, key, file, sha256):
        raise NotImplementedError

    def stored(self):
        raise NotImplementedError

    def attach(self, sid, key):
        raise NotImplementedError

    def attached(self, sid):
        raise NotImplementedError

    def detach(self, sid):
        raise NotImplementedError

    def delete_media(self, key):
        raise NotImplementedError

    def snapshots(self, sid):
        raise NotImplementedError

    def snapshot(self, sid, name, description, online):
        raise NotImplementedError

    def snapshot_problems(self, sid, online):
        raise NotImplementedError

    def revert(self, sid, name):
        raise NotImplementedError

    def delete_snapshot(self, sid, name):
        raise NotImplementedError

    def rescue(self, sid):
        raise NotImplementedError

    def rescue_on(self, sid):
        """Nothing, where rescue() names its password afterwards; else {password, note}: some name it only here."""
        raise NotImplementedError

    def rescue_off(self, sid):
        raise NotImplementedError

    def reinstall_ready(self, sid):
        """An error that says why, where a reinstall is not possible. Changes nothing."""
        raise NotImplementedError

    def reinstall(self, sid, start, made=lambda what: None):
        """The server anew with one of the provider's stock systems, which erases it. `start`: the start configuration by its form
        (reinstall.start_config). `made` hears of something new that costs money. Back when the new system runs."""
        raise NotImplementedError

    def offers(self):
        raise NotImplementedError

    def create(self, name, offer, place, user_data, ssh_key):
        raise NotImplementedError

    def delete(self, sid):
        raise NotImplementedError


def _state(word):
    return {"RUNNING": "on", "SHUTOFF": "off"}.get(word, word)


def _server(raw):
    live = raw.get("serverLiveInfo") or {}
    return {"id": str(netcup.server_id(raw.get("id"))), "name": raw.get("name"), "nickname": raw.get("nickname"), "hostname": raw.get("hostname"),
            "addresses": netcup.addresses(raw),
            "state": _state(live.get("state")), "state_word": live.get("state"),
            "arch": raw.get("architecture"), "memory_mb": live.get("maxServerMemoryInMiB"), "bootorder": live.get("bootorder"),
            "uefi": live.get("uefi"), "rescue": raw.get("rescueSystemActive"), "cpus": live.get("cpuCount"), "raw": raw}


class Netcup(Provider):
    id, name = "netcup", "netcup"
    can = ("servers", "disks", "power", "media", "snapshots", "rescue")
    numeric_ids = True
    list_fields = ("id", "name", "hostname", "nickname")
    login_lasts = " and lasts while it is used once in 30 days"

    @functools.cached_property
    def _api(self):
        return netcup.Netcup(self.token_path, self.base or os.environ.get("KIWI_NETCUP_API") or netcup.BASE)

    def sign_in(self, code=None):
        if code is None:
            self._login = self._api.login()
            return next(self._login)
        try:
            return next(self._login)
        finally:
            # Listing the account uses the login we kept, as it does from a separate command.
            del self._login
            self._api.access = None

    def account(self):
        return self._api.user_id()

    def public(self, value):
        return self._api.public(value) if isinstance(value, str) else value

    def listed(self):
        # vps list also shows servers without an address.
        return [dict(s, id=netcup.server_id(s.get("id"))) for s in self._api.servers()]

    def servers(self):
        rows = []
        for s in self._api.servers():
            sid = netcup.server_id(s.get("id"))
            d = _server(self._api.server(sid))
            identity(None, self, str(sid), d)
            # A network prefix protects a server, but is no address to install a master at.
            ip = next((a.get("ip") for a in d["raw"].get("ipv4Addresses") or [] if a.get("ip")), None)
            if ip:
                names = public_row(self, d, ("name", "nickname"))
                rows.append({"id": d["id"], "name": names["nickname"] or names["name"] or d["id"], "address": ip,
                             "label": " · ".join(str(x) for x in (names["nickname"], names["name"], ip) if x)})
        return rows

    def server(self, sid):
        d = _server(self._api.server(int(sid)))
        identity(None, self, str(sid), d)
        return dict(d, disks=self.disks(d["id"]))

    def find(self, word):
        # Look up the server before asking for any disks. KIWI_NEVER gets the first say.
        return _server(self._api.find(word))

    def disks(self, sid):
        return [{"name": d.get("name"), "size_gb": (d.get("capacityInMiB") or 0) / 1024, "key": [list(x) for x in netcup.disk_key(d)],
                 "mib": d.get("capacityInMiB"), "identity": {"id": d.get("id"), "uuid": d.get("uuid")},
                 "driver": d.get("storageDriver"), "device": netcup.device_for(d)} for d in self._api.disks(int(sid))]

    def format_disk(self, sid, name):
        self._api.format_disk(int(sid), name)

    def state(self, sid):
        return _state(self._api.state(int(sid)))

    def power(self, sid, on):
        try:
            self._api.power(int(sid), on)
        except KiwiError as e:
            if re.match(r"netcup PATCH /servers/%s: (?:4[0-9][0-9]|503) " % int(sid), str(e)):
                e.kind = "refused"
            raise

    def boot_order(self, sid, order):
        self._api.boot_order(int(sid), order)

    def upload(self, key, file, sha256):
        try:
            self._api.upload_iso(key, file, sha256=sha256, say=self._say)
        except KiwiError as e:
            if re.match(r"netcup POST\b.*?: 4[0-9][0-9] ", str(e)):
                e.kind = "refused"
            raise

    def stored(self):
        return self._api.stored_isos()

    def attach(self, sid, key):
        self._api.attach_iso(int(sid), key)

    def attached(self, sid):
        try:
            return self._api.attached_iso(int(sid))
        except KiwiError as e:
            if re.match(r"netcup GET /servers/\d+/iso: 404 ", str(e)):
                e.kind = "not-found"
            raise

    def detach(self, sid):
        self._api.detach_iso(int(sid))

    def delete_media(self, key):
        try:
            self._api.delete_iso(key)
        except KiwiError as e:
            if re.match(r"netcup DELETE \S+: 404 ", str(e)):
                e.kind = "not-found"
            raise

    def snapshots(self, sid):
        return self._api.snapshots(int(sid))

    def snapshot(self, sid, name, description, online):
        self._api.snapshot(int(sid), name, description, online)

    def snapshot_problems(self, sid, online):
        return self._api.snapshot_problems(int(sid), online)

    def revert(self, sid, name):
        self._api.revert(int(sid), name)

    def delete_snapshot(self, sid, name):
        self._api.delete_snapshot(int(sid), name)

    def rescue(self, sid):
        return self._api.rescue(int(sid))

    def rescue_on(self, sid):
        self._api.rescue_on(int(sid))

    def rescue_off(self, sid):
        self._api.rescue_off(int(sid))


GROUPS = ("servers", "disks", "power", "media", "snapshots", "rescue", "create", "reinstall")
KINDS = ("sign-in", "not-found", "busy", "refused", "away", "not-able")
LONGEST = 3600          # seconds: a plug-in gives up on its own long before (15 minutes)
WAITS = 120             # ...and a question waits so long for the one before it at the same login


class Plugin(Provider):
    """A folder of kiwi-providers: provider.yaml, and a program that answers one question per run. It gets the question and
    its own login on standard input, nothing else: no fleet file, no other login, none of this process's environment."""
    def __init__(self, folder, about):
        self.id, self.name = str(about["name"]), str(about["title"])
        self.can = tuple(g for g in GROUPS if g in about["can"])
        self.fields = tuple(dict(f) for f in about["fields"])
        self.untested = about["status"] != "ready"
        self.reinstall_words = str(about.get("reinstall") or "")
        self.iso = {k: str(about["iso"][k]) for k in ("way", "how", "cost")} if about["iso"] else None
        self._ids = re.compile(about["ids"])
        self._program = os.path.join(folder, "provider.py")

    def is_id(self, word):
        return bool(self._ids.fullmatch(str(word)))

    def public(self, value):
        if isinstance(value, str):
            for secret in self._secrets:
                value = value.replace(secret, "…")
        return value

    # ---- its login ----
    _secrets = ()
    list_fields = ("id", "name", "address", "label", "login", "note")

    def _login(self):
        try:
            login = json.loads(util.read_bytes(self.token_path).decode())["login"]
        except (OSError, ValueError, KeyError, TypeError):
            login = None
        if not isinstance(login, dict):
            raise self._error("sign-in", "No login of %s is here." % self.name)
        self._know(login)
        return login

    def _know(self, login):
        secret = {f["key"] for f in self.fields if f["secret"]}
        self._secrets = tuple({*self._secrets, *(v for k, v in login.items() if k in secret and isinstance(v, str) and v)})

    def _keep(self, login):
        """At once: a login that was renewed, or that remembers an order, may not wait for the end of the command."""
        self._know(login)
        try:
            if json.loads(util.read_bytes(self.token_path).decode())["login"] == login:
                return
        except (OSError, ValueError, KeyError, TypeError):
            pass
        folder = os.path.dirname(os.path.abspath(self.token_path))
        util.make_folder(folder)
        # (when it was kept: two copies of a fleet keep the newer, merge.py)
        util.write_bytes(self.token_path, json.dumps({"login": login, "at": int(time.time())}).encode(), 0o600)
        if os.path.basename(folder) == "secrets":       # (a fleet's: into its sealed store too)
            from . import store
            st = store.Store(os.path.dirname(folder))
            try:
                if st.exists():
                    st.sync()
            except (KiwiError, OSError):
                pass            # (the end of the command saves the store again, and says what is wrong)

    # ---- one question ----
    def _error(self, kind, text):
        e = KiwiError("%s: %s" % (self.name, self.public(" ".join(str(text).split()))[:400]))
        e.kind = kind if kind in KINDS else "refused"
        return e

    def _turn(self):
        """One question at a time per login: the next one needs the login as this one leaves it. An address of this Linux network
        namespace, as cli._local_install's: it goes with the process. (No lock on the folder: the store takes that one itself.)"""
        key = hashlib.sha256(os.path.realpath(self.token_path).encode()).hexdigest()[:32]
        turn = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC)
        until = time.monotonic() + WAITS
        while True:
            try:
                turn.bind("\0kiwi-provider-%d-%s" % (os.getuid(), key))
                return turn
            except OSError as e:
                if e.errno != errno.EADDRINUSE or time.monotonic() > until:
                    turn.close()
                    raise self._error("busy", "Another request is still under way. Try again when it is done.") from None
                time.sleep(0.2)

    def _ask(self, do, *, _made=None, **args):
        with self._turn():
            return self._run({"do": do, "args": args, "token": {} if do == "sign_in" else self._login()}, _made)

    def _run(self, question, made=None):
        if self.base:
            question["api"] = self.base
        with tempfile.TemporaryDirectory(prefix="kiwi-provider-") as work:
            try:
                proc = subprocess.Popen([sys.executable, "-I", "-B", self._program], cwd=work, text=True, encoding="utf-8", errors="replace",
                                        env={k: os.environ[k] for k in ("PATH", "SSL_CERT_FILE", "SSL_CERT_DIR") if k in os.environ},
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            except OSError as e:
                raise self._error("not-able", "Its plug-in did not start (%s)." % (e.strerror or e)) from e
            stop = threading.Timer(LONGEST, proc.kill)
            stop.daemon = True
            stop.start()
            answer = None
            try:
                try:
                    proc.stdin.write(json.dumps(question) + "\n")
                    proc.stdin.close()
                except BrokenPipeError:
                    pass
                for line in proc.stdout:
                    try:
                        said = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(said, dict):
                        continue
                    if isinstance(said.get("token"), dict):
                        self._keep(said["token"])
                    elif isinstance(said.get("made"), str):
                        if made:
                            made(self.public(said["made"])[:200])
                    elif isinstance(said.get("say"), str):
                        self._say("%s: %s" % (self.name, self.public(said["say"])))
                    elif "ok" in said or "error" in said:
                        answer = said
            finally:
                stop.cancel()
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=5 if answer else 0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                proc.wait()
                proc.stdout.close()
        if answer is None:
            raise self._error("away", "Its plug-in ended without an answer. Check the server at %s before you try again." % self.name)
        if "error" in answer:
            e = answer["error"] if isinstance(answer["error"], dict) else {}
            raise self._error(e.get("kind"), e.get("text") or "It gave no reason.")
        return answer["ok"]

    def _rows(self, value):
        if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
            raise self._error("away", "Its plug-in gave an answer of another form.")
        return value

    def _one(self, value):
        d = self._rows([value])[0]
        if not isinstance(d.get("id"), str) or not isinstance(d.get("addresses"), list):
            raise self._error("away", "Its plug-in gave an answer of another form.")
        try:        # they go into known_hosts, and its fixed network into the machine's settings
            if d.get("network"):
                net = d["network"]
                ipaddress.ip_interface(net["address"])
                for a in [net["gateway"], *(net.get("dns") or [])]:
                    ipaddress.ip_address(a)
        except (KeyError, TypeError, ValueError):
            raise self._error("away", "Its plug-in gave an answer of another form.") from None
        return dict(d, addresses=[a for a in d["addresses"] if isinstance(a, str) and _is_ip(a)])

    # ---- the interface ----
    def sign_in_with(self, keys):
        self._know(keys)
        got = self._ask("sign_in", **keys)
        if not isinstance(got, dict) or not isinstance(got.get("token"), dict):
            raise self._error("sign-in", "Its plug-in gave no login.")
        self._keep(got["token"])

    def account(self):
        return self._ask("account")

    def servers(self):
        # One without an address stays in the list and says so. It is no server to install a master at yet.
        return [dict(r, id=str(r.get("id")), address=r.get("address") or "",
                     note=r.get("note") or ("" if r.get("address") else NO_ADDRESS)) for r in self._rows(self._ask("servers"))]

    def server(self, sid):
        d = self._one(self._ask("server", id=sid))
        identity(None, self, str(sid), d)
        return d

    def find(self, word):
        return self._one(self._ask("find", word=str(word)))

    def disks(self, sid):
        return self._rows(self._ask("disks", id=sid))

    def format_disk(self, sid, name):
        self._ask("format_disk", id=sid, name=name)

    def state(self, sid):
        return self._ask("state", id=sid)

    def power(self, sid, on):
        self._ask("power", id=sid, on=bool(on))

    def boot_order(self, sid, order):
        self._ask("boot_order", id=sid, order=list(order))

    def upload(self, key, file, sha256):
        self._ask("upload", key=key, file=os.path.abspath(file), sha256=sha256)

    def stored(self):
        return self._ask("stored")

    def attach(self, sid, key):
        self._ask("attach", id=sid, key=key)

    def attached(self, sid):
        return self._ask("attached", id=sid)

    def detach(self, sid):
        self._ask("detach", id=sid)

    def delete_media(self, key):
        self._ask("delete_media", key=key)

    def snapshots(self, sid):
        return self._rows(self._ask("snapshots", id=sid))

    def snapshot(self, sid, name, description, online):
        self._ask("snapshot", id=sid, name=name, description=description, online=bool(online))

    def snapshot_problems(self, sid, online):
        return self._ask("snapshot_problems", id=sid, online=bool(online))

    def revert(self, sid, name):
        self._ask("revert", id=sid, name=name)

    def delete_snapshot(self, sid, name):
        self._ask("delete_snapshot", id=sid, name=name)

    def rescue(self, sid):
        return self._ask("rescue", id=sid)

    def rescue_on(self, sid):
        got = self._ask("rescue_on", id=sid)
        return got if isinstance(got, dict) else {}

    def rescue_off(self, sid):
        self._ask("rescue_off", id=sid)

    def reinstall_ready(self, sid):
        self._ask("reinstall_ready", id=sid)

    def reinstall(self, sid, start, made=lambda what: None):
        self._ask("reinstall", id=sid, start=dict(start), _made=made)

    def offers(self):
        return self._rows(self._ask("offers"))


NO_ADDRESS = "It has no IP address yet."


def shipped(folder=None):
    """{name: Plugin} of the plug-ins this release carries, in the order of their titles. A folder that is not as kiwi-providers'
    own check wants it is left out: tests/test_provider_plugins.py finds that before a release."""
    import yaml
    # (beside this package where it is installed: Kiwi Server starts without bin/kiwi-server and its KIWI_SERVER_HOME)
    beside = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "providers")
    folder = folder or (beside if os.path.isdir(beside) else os.path.join(util.home_dir(), "providers"))
    out = []
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        try:
            about = yaml.safe_load(util.read_text(os.path.join(folder, name, "provider.yaml")))
            if about["kind"] == "hosting" and about["status"] != "planned" and about["name"] == name:
                out.append(Plugin(os.path.join(folder, name), about))
        except (OSError, yaml.YAMLError, KeyError, TypeError, re.error):
            continue
    return {p.id: p for p in sorted(out, key=lambda p: p.name.lower())}


PROVIDERS = {p.id: p for p in (Netcup(),)}
PROVIDERS.update((k, p) for k, p in shipped().items() if k not in PROVIDERS)
DEFAULT = Netcup.id             # vps.server without vps.provider, and a server named directly
NEVER = netcup.NEVER
INSTALL = ("servers", "power", "media", "disks")
REINSTALL = ("servers", "power", "reinstall")       # no drive for the install media: reinstall.py
VPS = {"login": (), "list": ("servers",), "probe": ("servers",), "install": INSTALL, "detach": ("servers", "media"),
       "restart": ("servers", "power"), "snapshot": ("servers", "snapshots"), "snapshots": ("servers", "snapshots"),
       "revert": ("servers", "snapshots"), "rescue": ("servers", "power", "rescue"),
       "offers": ("create",)}


def hosters():
    """Where the wizard and Add can list the account's servers."""
    return {p.id: p for p in PROVIDERS.values() if "servers" in p.can}


def supports(name, *groups):
    return name in PROVIDERS and all(g in PROVIDERS[name].can for g in groups)


def allows(name, action):
    if action == "server":      # one page for the two groups
        return allows(name, "snapshots") or allows(name, "rescue")
    if action == "install":
        return bool(installs(name))
    return action in VPS and supports(name, *VPS[action])


def require(name, action):
    who = get(name)
    if not allows(name, action):
        raise KiwiError("Kiwi cannot %s at %s" % (action, who.name))
    return who


NO_INSTALL = "No install yet"
NO_MASTER = "Kiwi lists and restarts your servers at %s. It cannot install a master there yet."
NO_MASTER_SNAPSHOTS = "Kiwi lists and restarts your servers at %s and takes server snapshots. It cannot install a master there yet."


def takes_no_iso(name):
    """A provider where neither Kiwi nor a person can install a master: nothing leads to an ISO there."""
    p = PROVIDERS.get(name)
    return bool(p and p.iso and not p.iso["way"] and not installs(name))


def iso_way(name):
    """The line under a provider's name where Kiwi does not install by itself."""
    p = PROVIDERS.get(name)
    return p.iso["way"] or NO_INSTALL if p and p.iso else "ISO to upload"


def iso_words(name):
    """What a person has to know of an install there, in whole sentences: how the ISO gets there and what costs extra, or that
    there is no install yet. "" for one Kiwi installs at, and for a provider it knows nothing about."""
    p = PROVIDERS.get(name)
    if not p or not p.iso or installs(name):
        return ""
    if takes_no_iso(name):
        return (NO_MASTER_SNAPSHOTS if "snapshots" in p.can else NO_MASTER) % p.name
    return " ".join(x for x in (p.iso["how"], p.iso["cost"]) if x)


def installs(name):
    """Where Kiwi can install by itself. Else the machine gets its media made and is started by hand."""
    return name if supports(name, *INSTALL) or reinstalls(name) else ""


def installs_name(name):
    """What people call the provider where Kiwi can install; "" where it cannot."""
    return PROVIDERS[name].name if installs(name) else ""


def called(name):
    """Its name in a sentence; netcup where a machine names none."""
    return PROVIDERS[name or DEFAULT].name if (name or DEFAULT) in PROVIDERS else name


def reinstalls(name):
    """Where the install starts from a stock system of the provider: there is no drive for the install media, and no TPM."""
    return supports(name, *REINSTALL) and not supports(name, *INSTALL)


def reinstall_words(name):
    """What the question before an install says besides, such as a cost."""
    return PROVIDERS[name].reinstall_words if name in PROVIDERS and reinstalls(name) else ""


def session(who, token_path, base=None):
    p = copy.copy(who)
    p.token_path, p.base = token_path, base
    p._say = util.say
    return p


def using(client, say=util.say):
    """An existing API connection, also used by the standalone install drill."""
    if isinstance(client, Provider):
        if say is util.say:
            return client
        p = copy.copy(client)
    else:
        p = Netcup()
        p._api = client
    p._say = say
    return p


def title(p):
    """Its name in a list to choose from."""
    return "%s (untested)" % p.name if p.untested else p.name


def typed(p, keys):
    """What a person typed to sign in, for `fields`: {key: text}, only what the provider asks for."""
    keys = keys if isinstance(keys, dict) else {}
    out = {f["key"]: str(keys.get(f["key"]) or "").strip() for f in p.fields}
    if not any(out.values()):
        raise KiwiError("%s asks for: %s" % (p.name, ", ".join(f["title"] for f in p.fields)))
    if any(len(v) > 8192 or not v.isprintable() for v in out.values()):
        raise KiwiError("%s: a key is one line of plain characters" % p.name)
    return out


def login(p, show, code=None, keys=None):
    """`keys`: what a person typed, for a provider with `fields`. Any other shows a page and a code in the browser."""
    if p.fields:
        p.sign_in_with(typed(p, keys))
        return
    first = p.sign_in()
    if code:
        code(first["code"])
    show(first["show"])
    p.sign_in(first["code"])


def public_row(p, row, fields):
    # The API can add fields at any time. Even a field we show is no place for a whole nested reply.
    return {k: p.public(v) if isinstance(v, (str, int, float)) else None for k, v in row.items() if k in fields}


def label(p, server):
    row = public_row(p, server, ("nickname", "name"))
    return row.get("nickname") or row.get("name") or str(server["id"])


def choices(p):
    rows = [public_row(p, s, ("id", "name", "address", "label", "login", "note")) for s in p.servers()]
    return [dict(s, id=netcup.server_id(s.get("id"))) for s in rows] if p.numeric_ids else rows


def public_offer(p, o):
    """What a provider rents, as its API gives it. None: the API does not name it."""
    row = dict.fromkeys(("id", "title", "memory_mb", "disk_gb", "arch"))
    row.update(public_row(p, o, tuple(row)))
    plain = lambda v: p.public(v) if isinstance(v, (str, int, float)) and not isinstance(v, bool) else None        # noqa: E731
    price = o.get("price")
    row["price"] = ({str(k): plain(v) for k, v in price.items() if plain(v) is not None} or None) if isinstance(price, dict) else plain(price)
    row["places"] = [x for x in map(plain, o.get("places") or []) if x is not None]
    return row


def offer_line(p, o):
    """An offer for a person: (id, title, memory, disk, price). What the API does not name is said, never shown as 0."""
    row = public_offer(p, o)
    size = lambda v, words, per=1: words % round(v / per, 1) if isinstance(v, (int, float)) and v > 0 else ""       # noqa: E731
    price = row["price"]
    if isinstance(price, dict):         # by place
        try:
            low, high = min(map(float, price.values())), max(map(float, price.values()))
            price = "%.2f" % low if low == high else "%.2f to %.2f by place" % (low, high)
        except ValueError:
            price = None
    elif price is not None:
        price = price if isinstance(price, str) else "%.2f" % price
    return (str(row["id"] or ""), str(row["title"] or row["id"] or ""), size(row["memory_mb"], "%g GB RAM", 1024) or "RAM not named",
            size(row["disk_gb"], "%g GB disk") or "disk not named", price + " a month" if price else "price not named")


def off(sid):
    return "Server %s is off. Start it at the provider." % sid


class Protected(KiwiError):
    """A refusal also rules out erasing the machine over SSH."""


class Changed(KiwiError):
    """A lookup that names another server is no reason to try another way either."""


def reference(h, override=None):
    from . import remote
    ref = str(override or (h.cfg.get("vps") or {}).get("server") or remote.public_address(h) or h.name)
    return plain(h.provider(), ref)


def for_host(h):
    who = get(h.provider() or DEFAULT)
    return session(who, h.fleet.resolve_path(who.token_file()))


def check_provider(h, p):
    if h and (h.provider() or DEFAULT) != p.id:
        raise Changed("The hosting provider of %s changed. Check the server again." % h.name)


def recorded(state, name, provider):
    return [sid for key, rec in state.get("server_installs", {}).items()
            for at, _, sid in [key.partition(":")] if at == (provider or DEFAULT) and rec["name"] == name]


def identity(h, p, ref, server=None):
    """The provider and its permanent server id. An explicit id needs no login to ask the question.
    A name does. Once the provider answers, even an explicit id has to agree with the answer."""
    check_provider(h, p)
    ref = str(ref)
    explicit = p.is_id(ref)
    if server is None and not explicit:
        server = p.find(ref)
    sid = server.get("id") if server is not None else ref
    if p.numeric_ids:
        sid = str(p.number(sid))
        ref = netcup.plain(ref)
    if not isinstance(sid, str) or not sid:
        raise Changed("%s did not give a server id" % p.name)
    if explicit and sid != ref:
        raise Changed("%s returned server %s for %s. Check the server again." % (p.name, sid, ref))
    if h and not explicit:
        from . import fleetstate
        try:
            state = fleetstate.read(h.fleet.dir, strict=True)
        except KiwiError as e:
            raise Changed(str(e)) from e
        known = recorded(state, h.name, p.id)       # (a machine that moved has had several)
        if known and sid not in known:
            raise Changed("%s was installed on %s server %s. %s now names server %s. Check the settings again."
                          % (h.name, p.name, " and ".join(known), ref, sid))
    return p.id, sid


def confirmed(path, name):
    from . import config
    h = config.Fleet.load(path).select([name])[0]
    return server_key(*identity(h, for_host(h), reference(h)))


def server_called(path, name, key):
    """What a question calls the server: the name or address the settings give it, its address, and its permanent id."""
    from . import config, remote
    h = config.Fleet.load(path).select([name])[0]
    ref, address = str(reference(h)), str(remote.public_address(h) or "")
    try:
        ipaddress.ip_address(address)
    except ValueError:                  # (a name, which says nothing beside its id)
        address = ""
    said = ["" if for_host(h).is_id(ref) else ref, address, key]
    return ", ".join(x for x in dict.fromkeys(said) if x and x != name)


def known(path, name):
    """The permanent id of the server as the settings or its install have it, "" where only its provider can say which one its address or
    name means. That one is not asked here: a page is drawn while it is away too. A question waits for the answer (confirmed)."""
    from . import config, fleetstate
    h = config.Fleet.load(path).select([name])[0]
    p, ref = for_host(h), reference(h)
    if p.is_id(str(ref)):
        return server_key(*identity(h, p, ref))
    ones = recorded(fleetstate.read(h.fleet.dir, strict=True), name, p.id)
    return server_key(p.id, ones[0]) if len(ones) == 1 else ""


def agrees(answer, key):
    """Does the answer to a question still mean the server `key`? It names the permanent id: a name or an address can be another server's by now."""
    return canonical_key(answer) == key


def lookup(h, client, ref, expected=None):
    check_provider(h, client)
    expected = canonical_key(expected)
    if expected and client.is_id(ref) and server_key(*identity(h, client, ref)) != expected:
        raise Changed("The server changed from %s to %s. Check it again." % (expected, ref))
    server = client.find(ref)
    where, sid = identity(h, client, ref, server)
    if expected is not None and server_key(where, sid) != expected:
        raise Changed("%s now names %s server %s. You chose %s. Check the server again." % (ref, where, sid, expected))
    return dict(server, id=sid)


def _is_ip(text):
    try:
        return bool(ipaddress.ip_address(text))
    except ValueError:
        return False


def before(h, client, sid, override=None):
    """Right before changing the server. The fleet may have been replaced while a job waited."""
    if h:
        from . import config
        h = config.Fleet.load(h.fleet.path).select([h.name])[0]
    server = lookup(h, client, reference(h, override) if h else override or sid, server_key(client.id, sid))
    protect(server)
    return server


def protect(server):
    if untouchable(server):
        raise Protected("Server %s is listed in %s. Nothing was changed there." % (server["id"], NEVER))


def untouchable(server):
    return netcup.untouchable(server.get("raw") or server) or bool(netcup.never().intersection([str(server["id"]), *server.get("addresses", [])]))


def probe(p, s):
    """The public answer of vps probe, including the provider's own spelling of the state."""
    sid = s["id"]
    disks = p.disks(sid) if "disks" in p.can else [dict(d, mib=int(d["size_gb"] * 1024) if isinstance(d.get("size_gb"), (int, float)) else None)
                                                   for d in s.get("disks") or [] if isinstance(d, dict)]
    details = {"id": int(sid) if p.numeric_ids else sid, "name": s.get("name"), "hostname": s.get("hostname"), "nickname": s.get("nickname"),
               "state": s.get("state_word", s.get("state")), "architecture": s.get("arch"), "uefi": s.get("uefi"), "rescue": s.get("rescue"),
               "cpus": s.get("cpus"), "memory_mib": s.get("memory_mb"), "iso": p.attached(sid) if "media" in p.can else None}
    if s.get("login") or s.get("note") or not s.get("addresses"):
        details.update(login=s.get("login"), note=s.get("note") or (None if s.get("addresses") else NO_ADDRESS))
    out = public_row(p, details, details)
    out["disks"] = [public_row(p, d, ("name", "mib", "driver", "device")) for d in disks]
    for k, default in (("bootorder", None), ("addresses", [])):
        out[k] = [p.public(x) for x in s[k] if isinstance(x, str)] if isinstance(s.get(k), list) else default
    return out


def plain(name, word):
    p = PROVIDERS.get(name or DEFAULT)
    return netcup.plain(word) if p and p.numeric_ids else str(word)


def server_key(name, sid):
    return "%s:%s" % (name or DEFAULT, plain(name, sid)) if sid is not None else None


def canonical_key(key):
    return server_key(*key.split(":", 1)) if valid_key(key) else key


def valid_key(key):
    if not isinstance(key, str):
        return False
    name, _, sid = key.partition(":")
    return name in PROVIDERS and bool(sid) and (not PROVIDERS[name].numeric_ids or sid.isascii() and sid.isdigit())


def ram_boot(scratch):
    """A RAM master starts from its image. A scratch disk (targets/coreos_ram/live.py) is the one disk it does erase."""
    if scratch:
        return "It starts from its OS image in RAM. The scratch disk %s is erased at every boot." % scratch
    return "It starts from its OS image in RAM and its disk stays as it is."


def get(name):
    if name not in PROVIDERS:
        raise KiwiError("%r is no hosting provider kiwi-server knows (it knows: %s)" % (name, ", ".join(PROVIDERS)))
    return PROVIDERS[name]
