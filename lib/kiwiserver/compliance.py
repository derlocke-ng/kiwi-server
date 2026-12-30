"""Documents for audits (docs/design/compliance.md, proposal 3): drafts of what an audit asks for,
written from what the fleet knows. `kiwi-server compliance <fleet>`; "Documents for audits" on the
control page's Network settings and in the app's do the same and give a zip.

Seven files: a note on what they are, the technical and organisational measures (GDPR Art. 32),
the record of processing (Art. 30), the crypto concept, the backup concept, an outline of a
Verfahrensdokumentation (GoBD Rz. 151 ff.) and the lists of machines and apps. In German or
English: one folder of templates per language (compliance_docs/<lang>/), the facts from one place
(gather). Each file says that it is a draft for the operator's data protection officer, tax
advisor or security officer, and has blanks for what the network cannot know.

Nothing secret goes in. The facts hold names, kinds, numbers and switches: no password, key,
token, e-mail address or IP address, and of a place at another provider only its domain (some
services put a token in the host name). Before anything is written, every document is checked
against the fleet's and the store's secret values (leaks) and for addresses; a document that
shows one is not written at all. Nor is anything written while a machine's parts cannot be
worked out (unresolved): the documents would say it holds nothing.

It reads what is on this computer (the fleet file, its state file, the store) and changes nothing:
it opens no connection (no machine, no provider, no Riseup: riseup.offline; module sources only as
they are cached here: load) and makes no seed (Fleet.make_seed).
"""
import io
import ipaddress
import json
import os
import re
import time
import urllib.parse
import zipfile

import jinja2

from . import targets as systems
from . import VERSION, atrest, config, controlsync, cyberrisiko, erase, privacy, providers, recovery, riseup, titles as titlesmod, util
from .util import KiwiError

LANGS = ("de", "en")
TEXTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "compliance_docs")
DOCS = ("readme", "tom", "processing", "crypto", "backup", "procedure", "lists", "cyberrisiko")
FILES = {
    "de": {"readme": "00-lies-mich.md", "tom": "01-technische-und-organisatorische-massnahmen.md",
           "processing": "02-verzeichnis-von-verarbeitungstaetigkeiten.md", "crypto": "03-kryptokonzept.md",
           "backup": "04-datensicherungskonzept.md", "procedure": "05-verfahrensdokumentation.md",
           "lists": "06-maschinen-und-apps.md", "cyberrisiko": "07-cyberrisikocheck.md"},
    "en": {"readme": "00-read-me.md", "tom": "01-technical-and-organisational-measures.md",
           "processing": "02-record-of-processing.md", "crypto": "03-crypto-concept.md",
           "backup": "04-backup-concept.md", "procedure": "05-verfahrensdokumentation.md",
           "lists": "06-machines-and-apps.md", "cyberrisiko": "07-cyberrisikocheck.md"},
}
FOLDER = {"de": "pruefunterlagen", "en": "audit-documents"}

# the parts that hold personal data, each an activity of the record of processing (Art. 30);
# their words are in the templates. "vpn" (a master's VPN and its name lookups) and "control"
# (the control page) are activities of their own.
PERSONAL = ("accounts", "accounts-public", "cloud", "opencloud", "paperless", "immich", "xmpp", "vault", "git", "firefox-sync",
            "authenticator", "paste", "nostr-relay", "btcpay")
# the parts that commonly hold documents the tax office may ask for (GoBD)
TAX = ("paperless", "cloud", "opencloud", "btcpay")
# parts whose database is dumped with pg_dumpall before each backup (docs/backups.md)
DUMPED = ("cloud", "immich", "paperless", "firefox-sync", "btcpay")
PIHOLE_DAYS = 91            # Pi-hole's own default for its query log (FTL database.maxDBdays)

# how people call an exit provider or a resolver gluetun knows by its word
NAMES = {"mullvad": "Mullvad", "protonvpn": "Proton VPN", "airvpn": "AirVPN", "ivpn": "IVPN",
         "windscribe": "Windscribe", "nordvpn": "NordVPN", "surfshark": "Surfshark", "expressvpn": "ExpressVPN",
         "private internet access": "Private Internet Access", "cyberghost": "CyberGhost", "torguard": "TorGuard",
         "riseup": "Riseup", "cloudflare": "Cloudflare", "google": "Google", "quad9": "Quad9", "quad9 unfiltered": "Quad9",
         "libredns": "LibreDNS", "cira family": "CIRA", "opendns": "OpenDNS"}
# an offsite place by its host name
PLACES = ((r"(^|\.)sd2dav\.1und1\.de$", "1&1 (SmartDrive)"), (r"(^|\.)your-storagebox\.de$", "Hetzner (Storage Box)"),
          (r"(^|\.)your-backup\.de$", "Hetzner (Storage Box)"))

# keys in the fleet file whose values must never show up in a document
_SECRET_KEY = re.compile(r"password|passphrase|secret|token|private_key|preshared_key|(^|_)key$|email|hash", re.I)
_MAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
# keys whose value is an address that may carry a secret in its path or its user: an ntfy topic, a webhook
_SECRET_URL = re.compile(r"(^|_)url$|^heartbeat$|webhook", re.I)
_MIN = 8                    # shorter values are words, not secrets worth a check


# ---- the facts --------------------------------------------------------------------------
def _host_of(url):
    """The host name of an address, nothing else: no user, no path, no port."""
    try:
        return (urllib.parse.urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""


def _is_address(text):
    try:
        ipaddress.ip_address(str(text))
        return True
    except ValueError:
        return False


# second-level labels under a country's ending that are not a domain of their own (example.co.uk)
_SECOND = {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go", "ltd", "plc"}


def _domain(host):
    """The registrable domain of a host name (pipedream.net of abc123.m.pipedream.net): a token some
    services put in the host name stays out. Without the public suffix list: the last two labels, three
    under a country's ending with a second level (example.co.uk)."""
    labels = [x for x in str(host or "").lower().split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    n = 3 if labels[-2] in _SECOND and len(labels[-1]) == 2 else 2
    return ".".join(labels[-n:])


def _place_name(url):
    host = _host_of(url)
    if not host or _is_address(host):       # an address is not named: the place is a blank to fill in
        return "", ""
    for pattern, name in PLACES:
        if re.search(pattern, host):
            return name, _domain(host)
    return "", _domain(host)


def _reach(x):
    """A word for what a group reaches: a name as it is, an address or a range as "@address" or
    "@range" (the templates say "an address", "an address range"); no address goes in a document."""
    x = str(x)
    try:
        net = ipaddress.ip_network(x.split(":")[0] if x.count(":") == 1 else x, strict=False)
    except ValueError:
        return x
    return "@address" if net.num_addresses == 1 else "@range"


_V4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?!\d|\.\d)")
_V6 = re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:/\d{1,3})?(?![\w:])")


def addresses(text):
    """The IPv4 and IPv6 addresses (or ranges) a text holds."""
    found = []
    for cand in _V4.findall(text) + [m.group(0) for m in _V6.finditer(text)]:
        if ":" in cand and sum(1 for g in cand.split("/")[0].split(":") if g) < 2:
            continue                        # "::" and the like: not an address worth the name
        try:
            ipaddress.ip_interface(cand)
        except ValueError:
            continue
        found.append(cand)
    return found


def _named(word):
    w = str(word or "").strip()
    return NAMES.get(w.lower(), w)


def _site(h, roles):
    """Where a machine stands: "hoster" for a rented one, else where it reports from, or its network.site."""
    return recovery._place(h, roles)


def _disk(h):
    """encrypted, ram, accepted (plain, accepted by a person) or plain: as the network writes it."""
    if systems.get(h.target).IN_RAM:
        return "ram"
    if atrest.written(h):
        return "encrypted"
    return "accepted" if atrest.accepted(h) else "plain"


def _data_disks(h):
    try:
        from . import unlock
        mounts = config.mounts_of(h.cfg, system_plain=unlock.plain_system(h))
    except KiwiError:
        return []
    return [{"at": at, "state": ("encrypted" if enc else "plain") if fmt else "as-found"} for _d, at, fmt, enc in mounts]


def _set(h, module):
    return h.module_settings.get(module) or {}


def _dns_days(h):
    s = _set(h, "dns")
    # Pi-hole's own variable wins even over an explicit query_days. Never copy free text into a document.
    for k, v in (s.get("extra_env") or {}).items():
        if str(k).upper() == "FTLCONF_DATABASE_MAXDBDAYS":
            return int(v) if re.fullmatch(r"[0-9]{1,9}", str(v)) else None
    return s.get("query_days") or PIHOLE_DAYS


def _cloud(s):
    """As in modules/cloud/module.yaml: a zero leaves the company's value, else Nextcloud's own setting."""
    company = bool(s.get("company"))
    return {"company": company, "audit": company or bool(s.get("audit_log")),
            "activity": s.get("activity_keep_days") or (90 if company else None),
            "versions": s.get("versions_keep_days") or (3650 if company else None),
            "trash": s.get("trash_keep_days") or (3650 if company else None)}


def _kept(h):
    s = _set(h, "backup-server")
    out = {}
    for k, default in (("keep_daily", 7), ("keep_weekly", 4), ("keep_monthly", 6), ("keep_yearly", 0)):
        try:
            out[k[5:]] = int(s.get(k) if s.get(k) is not None else default)
        except (TypeError, ValueError):
            out[k[5:]] = default
    return out


def _keeps_data(ms, m):
    try:
        return recovery.keeps_data(ms.get(m))
    except (KiwiError, AttributeError, KeyError):
        return False


def unresolved(fleet, roles, ms, hosts):
    """[(machine, why)] of the machines with parts whose parts could not be worked out from their
    settings (recovery._resolved leaves them out): the documents would say they have none."""
    from . import roles as rolesmod
    out = []
    for h in fleet.hosts.values():
        role = roles.get(h.role)
        if h.name in hosts or (role is not None and not role.stack):
            continue                        # resolved, or a bare machine: it has no parts
        why = "its role %s is not known" % h.role
        if role is not None:
            try:
                rolesmod.resolve_settings(role, h, ms)
                why = "its settings did not resolve"
            except (KiwiError, KeyError, TypeError, ValueError, OSError, AttributeError) as e:
                why = str(e).replace("\n", " ")[:200] or e.__class__.__name__
        out.append((h.name, why))
    return out


def load(path):
    """(fleet, roles, modules) as cli.load gives them, without the network and without changing
    anything: module sources only as this computer has them already, the store not touched."""
    from kiwimodules import modules as modmod
    from . import names as namesmod, roles as rolesmod, sources as sourcesmod, store as storemod
    st = storemod.Store.for_fleet(path)
    if st.locked() and not os.environ.get("KIWI_SECRETS_DIR"):
        raise util.NamedError("store-locked", "the secret store is closed: open it first")
    fleet = config.Fleet.load(path)
    fleet.make_seed = False
    extra = []
    for src in getattr(fleet, "module_sources", None) or []:
        folder = sourcesmod.cached(src)
        if folder is None:
            raise KiwiError("the module source %s is not on this computer yet, and the documents are written "
                            "without the network: set up or render the network once, then write them again" % src["name"])
        extra.append((src["name"], folder))
    ms = modmod.discover(extra=extra)
    namesmod.assign(fleet, ms)
    return fleet, rolesmod.discover(), ms


def _resolve(fleet, roles, ms):
    """The machines with their parts and settings (recovery._resolved), offline: Riseup is not asked,
    no seed is made."""
    fleet.make_seed = False
    with riseup.offline():
        return recovery._resolved(fleet, roles, ms)


def _seen(proof):
    """What the last look proves of the backups (recovery.proof), as the documents say it: its date, the machines whose copy
    elsewhere it saw, missed or did not hear of, and the last restore test of each app."""
    p = proof or {}
    day = lambda at: util.at(at, "%Y-%m-%d") if at else ""     # noqa: E731
    away = {n: ok for n, ok in (p.get("copies") or {}).items() if ok is not False or n in (p.get("away") or ())}
    results = []
    for n, o in sorted((p.get("said") or {}).items()):
        for t in (((o.get("facts") or {}).get("backup") or {}).get("tests") or []) if o.get("ok") else []:
            results.append({"machine": n, "part": str(t.get("part") or ""), "date": day(t.get("at")), "dump": bool(t.get("dump")),
                            "result": "ok" if t.get("ok") else "untested" if t.get("untested") else "failed"})
    return {"date": day(p.get("looked")), "away": sorted(n for n, ok in away.items() if ok),
            "away_late": sorted(n for n, ok in away.items() if ok is False),
            "away_unseen": sorted(n for n, ok in away.items() if ok is None), "results": results}


def gather(fleet, roles, ms, now=None, hosts=None):
    """What the documents say, from the fleet alone: names, kinds, numbers and switches. `hosts`:
    the machines with their parts and settings resolved (recovery._resolved), when made already."""
    from . import backup as backupmod, cli, clientagent, control as controlmod, federation, partstandby, sshca, \
        store as storemod
    now = now if now is not None else util.local(time.time())
    hosts = hosts if hosts is not None else _resolve(fleet, roles, ms)
    titles = {}
    for h in hosts.values():
        privacy.fill(h)         # recovery._resolved can have fallen back to the settings as written, before the first apply
        for m in h.modules:
            try:
                titles[m] = ms.get(m).title or m
            except (KiwiError, AttributeError, KeyError):
                titles[m] = m

    def kind(h):
        if h.standby_of:
            return "standby"
        return h.role if h.role in ("master", "node", "bare") else ("node" if h.role.startswith("node") else h.role)

    machines = []
    for h in sorted(fleet.hosts.values(), key=lambda x: (kind(x) not in ("master", "standby"), x.name)):
        r = hosts.get(h.name)
        u = h.updates()
        unlock = h.cfg.get("unlock") or {}
        provider = h.provider()
        machines.append({
            "name": h.name, "hostname": h.hostname, "kind": kind(h), "standby_of": h.standby_of or "",
            "role": h.role, "system": h.target, "site": _site(h, roles),
            "provider": providers.get(provider).name if provider in providers.PROVIDERS else provider,
            "disk": _disk(h), "data_disks": _data_disks(h),
            "rings": len(unlock.get("rings") or []), "at_boot": str(unlock.get("at_boot") or "automatic"),
            "leash": bool(unlock.get("leash")),
            "parts": list(r.modules) if r is not None else [],
            "updates": {"enabled": bool(u.get("enabled", True)), "days": list(u.get("days") or []),
                        "time": str(u.get("time") or ""), "minutes": int(u.get("length_minutes") or 0)},
            "proxy": bool(r is not None and "reverse-proxy" in r.modules),
            "public": bool(r is not None and "reverse-proxy" in r.modules and _set(r, "reverse-proxy").get("public")),
            "hsts": bool(r is not None and "reverse-proxy" in r.modules and _set(r, "reverse-proxy").get("hsts", True) is not False),
            "ssh_password": bool((h.cfg.get("admin") or {}).get("ssh_password_auth")),
        })
    by_name = {m["name"]: m for m in machines}
    sites = {}
    for m in machines:
        sites.setdefault(m["site"], []).append(m["name"])

    # backups: who sends what where, and what the stores keep
    backups, stores = [], []
    for h in sorted(hosts.values(), key=lambda x: x.name):
        keeps = [m for m in h.modules if _keeps_data(ms, m)]
        if "backup-server" in h.modules:
            s = _set(h, "backup-server")
            name, host = _place_name(s.get("offsite_url"))
            stores.append({"machine": h.name, "site": by_name[h.name]["site"], "kept": _kept(h),
                           "pruned": backupmod.prune_every(h) != "off",
                           "offsite": {"name": name, "host": host, "time": str(s.get("offsite_time") or "05:30"),
                                       "kind": "sftp" if str(s.get("offsite_url") or "").startswith("sftp:") else "webdav"}
                           if s.get("offsite_url") else None})
        if not keeps and "backup" not in h.modules:
            continue
        servers = [x for x in dict.fromkeys(recovery._server_host(fleet, u) for u in recovery._servers(h))] \
            if "backup" in h.modules else []
        backups.append({"machine": h.name, "site": by_name[h.name]["site"], "parts": keeps,
                        "dumped": [m for m in keeps if m in DUMPED], "backed": "backup" in h.modules,
                        "servers": servers, "elsewhere": [s for s in servers if s in by_name and by_name[s]["site"] != by_name[h.name]["site"]],
                        "at": str(_set(h, "backup").get("at") or "03:00") if "backup" in h.modules else "",
                        "restore": str(_set(h, "backup").get("restore") or "auto")})
    kept_by = {s["machine"]: s for s in stores}
    for b in backups:
        # how long what was deleted stays in them, once pruned: (number, unit), and the servers nothing prunes
        kept = [erase.longest(kept_by[s]["kept"]) for s in b["servers"] if s in kept_by]
        b["longest"] = max(kept, key=lambda x: x[0])[1:] if any(k[0] for k in kept) else None
        b["endless"] = [s for s in b["servers"] if s in kept_by and not kept_by[s]["pruned"]]
        b["tested"] = str(_set(hosts[b["machine"]], "backup").get("restore_test") or "off") == "weekly"
        b["offsite"] = list(dict.fromkeys(kept_by[s]["offsite"]["name"] or kept_by[s]["offsite"]["host"] or ""
                                          for s in b["servers"] if s in kept_by and kept_by[s]["offsite"]))
        b["together"] = bool(b["backed"] and b["parts"] and b["servers"] and not b["elsewhere"] and not b["offsite"])
        b["itself"] = bool(b["backed"] and b["servers"] and all(x == b["machine"] for x in b["servers"]))

    # the network's own copy
    try:
        state = cli.fleet_state(fleet)
    except (OSError, ValueError, KiwiError):
        state = {}
    rec = state.get("copy") or {}
    times = [t for t in (rec.get("hosts") or {}).values()] + [x for x in ((rec.get("local") or {}).get("time"),
                                                                       rec.get("fetched")) if x]
    b = fleet.defaults.get("backup") or {}
    st = storemod.Store.for_fleet(fleet.path)
    store_exists = st.exists()
    computers = [n for n, _k in st.ways() if n not in ("recovery", storemod.EMERGENCY)] if store_exists else []
    copy = {"hosts": [str(x) for x in b.get("hosts") or []], "keep": int(b.get("keep") or 10),
            "last": util.at(max(times), "%Y-%m-%d") if times else "",
            "store": store_exists, "computers": len(computers), "control": "control" in computers,
            # a store made before 2.170.0 signs its copies only once it has its copy key (backup.create_copy)
            "signed": store_exists and os.path.isfile(fleet.resolve_path("secrets/" + storemod.COPY_KEY))}
    # old snapshots go when someone prunes (Prune now, a timer on a computer that manages it), and by themselves on the
    # control node (control.prune_tick), as often as the backup servers' prune_every says
    try:
        last = json.loads(util.read_text(fleet.resolve_path("output/prune.json"))).get("time")
    except (OSError, ValueError, AttributeError):
        last = None
    servers = [h for h in hosts.values() if "backup-server" in h.modules]
    every = sorted({backupmod.prune_every(h) for h in servers} - {"off"})
    prune = {"timer": backupmod.timer_on(fleet.path),
             "here": bool(os.environ.get("KIWI_CONTROL_HOST")),
             "control": any("control" in h.modules for h in hosts.values()) and bool(every), "every": " / ".join(every),
             "last": util.at(int(last), "%Y-%m-%d") if isinstance(last, (int, float)) else ""}

    # access
    masters = [h for h in fleet.masters()]
    first = hosts.get(masters[0].name) if masters else None
    groups = []
    vs = _set(first, "vpn-server") if first is not None else {}
    for name, g in sorted((vs.get("groups") or {}).items()):
        if not isinstance(g, dict):
            continue
        reach = g.get("reach", ["all"])
        reach = list(dict.fromkeys(_reach(x) for x in (reach if isinstance(reach, list) else [reach])))
        groups.append({"name": str(name), "reach": reach, "admin": bool(g.get("admin")),
                       "peers": g.get("peers", True) is not False, "internet": g.get("internet", True) is not False})
    accounts = None
    for h in hosts.values():
        if "accounts" in h.modules:
            s = _set(h, "accounts")
            accounts = {"machine": h.name, "second_factor": bool(s.get("second_factor")), "signup": bool(s.get("signup", True)),
                        "min_length": int(s.get("password_min_length") or 12)}
            break
    from . import people as peoplemod
    peoplemod.connected(fleet, hosts.values())
    signed_in = sorted({m for h in hosts.values() for m in h.modules if _set(h, m).get("accounts_client")})
    control = None
    for h in hosts.values():
        if "control" in h.modules:
            s = _set(h, "control")
            control = {"machine": h.name, "hours": controlmod.SESSION_HOURS, "idle": controlmod.SESSION_IDLE_MINUTES,
                       "min_password": controlmod.MIN_PASSWORD, "status_page": bool(s.get("status_page", True)),
                       "more": bool(s.get("allow_from")), "accounts": controlsync.by_accounts(fleet.dir)}
            break
    keys = set()
    for h in fleet.hosts.values():
        try:
            keys.update(" ".join(k.split()[:2]) for k in h.ssh_keys())
        except KiwiError:
            pass
    key_kinds = {}
    for k in keys:                          # how many of each kind; the keys themselves stay out
        key_kinds[k.split()[0]] = key_kinds.get(k.split()[0], 0) + 1

    # who else takes part: the hosters, the exit, the resolver, the offsite places, Let's Encrypt, messages
    processors = []
    first = masters + [x for x in fleet.hosts.values() if x.standby_of]
    for h in first + [x for x in fleet.hosts.values() if x not in first]:       # (a rented node: its hoster only)
        m = by_name[h.name]
        if m["site"] == "hoster":
            processors.append({"kind": "hoster", "name": m["provider"], "machine": h.name})
        r = hosts.get(h.name)
        if r is None or h.standby_of or h not in masters:
            continue
        vc = _set(r, "vpn-client")
        if "vpn-client" in r.modules:
            p = str(vc.get("vpn_provider") or "custom")
            written = str((((h.cfg.get(h.role) or {}).get("vpn-client")) or {}).get("vpn_provider") or "")
            if written == "riseup":         # riseup.settle made it a custom OpenVPN config
                p = "riseup"
            proto = "openvpn" if (str(vc.get("vpn_type") or "wireguard") == "openvpn" or p == "riseup"
                                  or (p == "custom" and vc.get("openvpn_config"))) else "wireguard"
            processors.append({"kind": "exit", "name": "" if p == "custom" else _named(p), "machine": h.name,
                               "proto": proto})
            processors.append({"kind": "resolver", "name": _named(vc.get("dot_providers") or "cloudflare"), "machine": h.name})
    for s in stores:
        if s["offsite"]:
            processors.append({"kind": "offsite", "name": s["offsite"]["name"], "host": s["offsite"]["host"],
                               "machine": s["machine"]})
    if any(m["public"] for m in machines):
        processors.append({"kind": "acme", "name": "Let's Encrypt (ISRG)", "machine": ", ".join(m["name"] for m in machines if m["public"])})
    n = fleet.defaults.get("notify") or {}
    for what, url in (("mail", "smtp://" + str((n.get("mail") or {}).get("host") or "") if (n.get("mail") or {}).get("host") else ""),
                      ("ntfy", (n.get("ntfy") or {}).get("url")), ("webhook", (n.get("webhook") or {}).get("url")),
                      ("heartbeat", n.get("heartbeat"))):
        host = _host_of(url)
        if host and not _is_address(host):
            processors.append({"kind": "notify", "name": _domain(host), "how": what, "machine": ""})
    try:
        partners = sorted(federation.partners(fleet.dir))
    except KiwiError:
        partners = []
    try:
        clients = [{"name": n, "managed": str((b or {}).get("kind") or "personal") == "managed"}
                   for n, b in sorted(clientagent.names(fleet).items())]
    except KiwiError:
        clients = []

    # the activities of the record of processing
    activities = []
    audit_days = privacy.days(fleet.defaults, "audit_days")
    for h in sorted(hosts.values(), key=lambda x: x.name):
        for mod in h.modules:
            if mod not in PERSONAL:
                continue
            s = _set(h, mod)
            kept = []
            if mod == "xmpp":
                kept = [("history_days", s.get("history_days", 0)), ("file_days", s.get("file_days", 30))]
            elif mod == "paste":
                kept = [("paste_expire", str(s.get("default_expire") or "1week"))]
            elif mod == "nostr-relay":
                kept = [("keep_days", s.get("keep_days", 0))]
            elif mod == "cloud":
                kept = [("nextcloud", _cloud(s))]
            activities.append({"part": mod, "title": titles.get(mod, mod), "machine": h.name, "site": by_name[h.name]["site"],
                               "kept": kept, "accounts": mod in signed_in, "faces": mod == "immich" and s.get("machine_learning", True) is not False,
                               "ocr": str(s.get("ocr_language") or "eng") if mod == "paperless" else "",
                               "backup": next((x for x in backups if x["machine"] == h.name and x["backed"]), None)})
    for h in masters:
        r = hosts.get(h.name)
        if r is not None and "vpn-server" in r.modules:
            activities.append({"part": "vpn", "title": "VPN", "machine": h.name, "site": by_name[h.name]["site"],
                               "kept": [("pihole_days", _dns_days(r))] if "dns" in r.modules else [], "accounts": False,
                               "faces": False, "ocr": "", "backup": None})
    if control:
        activities.append({"part": "control", "title": titles.get("control", "control"), "machine": control["machine"],
                           "site": by_name[control["machine"]]["site"], "kept": [("audit", audit_days)], "accounts": False,
                           "faces": False, "ocr": "", "backup": next((x for x in backups if x["machine"] == control["machine"] and x["backed"]), None)})

    # the logs that hold addresses or names of people
    logs = []
    strangers = {h.name for h in masters} if any(m["public"] for m in machines) else set()      # what is public goes through them
    for kind_, mod in (("journal", ""), ("pihole", "dns"), ("nginx", "reverse-proxy"), ("fail2ban", "fail2ban"),
                       ("nextcloud", "cloud"), ("xmpp", "xmpp")):
        by_days = {}
        for m in machines:
            if mod and mod not in m["parts"]:
                continue
            # nginx has files of its own only where strangers reach it (the module's web_logs). Everywhere else, and there
            # too, each request goes to the journal (found on kiwi2, 30 Dec 2026: four weeks of them, the document said two days)
            if kind_ == "nginx" and not (m["public"] or m["name"] in strangers):
                continue
            h = hosts.get(m["name"])
            if not mod:
                days = privacy.days(fleet.hosts[m["name"]].cfg, "logs_days")
            elif mod == "dns":
                days = _dns_days(h)
            elif mod == "cloud":
                days = _cloud(_set(h, mod))["activity"]
            else:
                days = _set(h, mod).get("history_days" if mod == "xmpp" else "logs_days")
            by_days.setdefault(days, []).append(m["name"])
        logs.extend({"kind": kind_, "machines": on, "days": days, "web": any("reverse-proxy" in by_name[n]["parts"] for n in on)}
                    for days, on in by_days.items())
    if control:
        logs.append({"kind": "audit", "machines": [control["machine"]], "days": audit_days})

    tls = fleet.defaults.get("tls") or {}
    return {
        "date": now.strftime("%Y-%m-%d"), "version": VERSION, "domain": str(fleet.defaults.get("domain") or ""),
        "machines": machines, "by": by_name, "sites": sites, "titles": titles,
        "masters": [h.name for h in masters], "standbys": [(h.standby_of, h.name) for h in fleet.hosts.values() if h.standby_of],
        "proof": _seen(None),
        "ready": [{"machine": a, "part": p, "on": m} for a, p, m in partstandby.links(fleet)],
        "backups": backups, "stores": stores, "netcopy": copy, "prune": prune, "clients": clients,
        "groups": groups, "admin_from_mesh": vs.get("admin_from_mesh", True) is not False if vs else None,
        "accounts": accounts, "signed_in": signed_in, "control": control,
        "ssh": {"kinds": key_kinds, "ca": sshca.exists(fleet), "password": [m["name"] for m in machines if m["ssh_password"]]},
        "tls": {"ca_days": int(tls.get("days") or 3650), "cert_days": int(tls.get("cert_days") or 825),
                "constraints": bool(tls.get("name_constraints")), "auto": tls.get("auto", True) is not False},
        "processors": processors, "partners": partners, "activities": activities, "logs": logs,
        "tax": [a for a in activities if a["part"] in TAX],
        # what erasing a person leaves to a person (erase.py asks the others)
        "by_hand": [{"machine": h.name, "part": m} for h in sorted(hosts.values(), key=lambda x: x.name) for m in h.modules
                    if m in erase.BY_HAND],
        "onion": sorted(h.name for h in hosts.values() if "onion" in h.modules),
        "fail2ban": sorted(h.name for h in hosts.values() if "fail2ban" in h.modules),
        "order": [h.name for h in recovery.rebuild_order(fleet, roles, hosts)],
        "rings": sorted({r for h in hosts.values() if "tang" in h.modules for r in (_set(h, "tang").get("rings") or {})}),
        "ring_machines": sorted(h.name for h in hosts.values() if "tang" in h.modules),
        "ring_plain": sorted(h.name for h in hosts.values() if "tang" in h.modules and by_name[h.name]["disk"] in ("plain", "accepted")),
    }


# ---- the documents ----------------------------------------------------------------------
def _env(lang):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(TEXTS, lang)), undefined=jinja2.StrictUndefined,
                             autoescape=False, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    words = {s.NAME: s.COMPLIANCE[lang] for s in systems.default_first()}
    env.globals["system_names"] = {key: title for key, (title, _) in words.items()}
    env.globals["system_updates"] = {key: updates for key, (_, updates) in words.items()}
    env.filters["cell"] = lambda v: str(v if v is not None else "").replace("|", "/").replace("\n", " ")
    env.filters["names"] = lambda items, word=",": _join(items, word)
    env.filters["module_title"] = titlesmod.title         # "onion"|module_title: its title, from module.yaml
    return env


def _join(items, last):
    items = [str(x) for x in items]
    if len(items) < 2:
        return "".join(items)
    return ", ".join(items[:-1]) + " " + last + " " + items[-1]


def write(facts, lang, checks=()):
    """{file name: Markdown} of every document, in that language. `checks`: conformity.checks, for the CyberRisikoCheck's sheet."""
    if lang not in LANGS:
        raise KiwiError("the documents are written in %s, not %r" % (" or ".join(LANGS), lang))
    env = _env(lang)
    out = {}
    for doc in DOCS:
        text = env.get_template(doc + ".md.j2").render(f=facts, files=FILES[lang], points=cyberrisiko.answers(checks, lang))
        out[FILES[lang][doc]] = re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"
    return out


_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{20,}")     # key material in a file of the store: base64, hex, a token
_STORE_FILES = 4000                                 # files of secrets/ looked at, at most
_STORE_SIZE = 256 * 1024                            # and bytes of each


def store_values(fleet):
    """{value: where} of what the network's secrets/ holds: the seed, what `secrets keep` keeps
    (pins.json: a mail password, an ntfy token), and every run of key material in its files."""
    out = {}
    try:
        for k, v in (fleet.pins() or {}).items():
            if isinstance(v, str) and len(v) >= _MIN:
                out.setdefault(v, "secrets/pins.json %s" % k)
    except (OSError, ValueError, AttributeError):
        pass
    top, seen = fleet.resolve_path("secrets"), 0
    for root, _dirs, files in os.walk(top, followlinks=True):
        for name in sorted(files):
            path = os.path.join(root, name)
            seen += 1
            if seen > _STORE_FILES:
                return out
            try:
                if os.path.getsize(path) > _STORE_SIZE:
                    continue
                data = util.read_bytes(path)
            except OSError:
                continue
            where = "secrets/" + os.path.relpath(path, top)
            if name == "seed":
                out.setdefault(data.hex(), where)
                text = data.decode("latin-1").strip()
                if len(text) >= _MIN:
                    out.setdefault(text, where)
            for tok in _TOKEN.findall(data.decode("utf-8", "replace")):
                if re.search(r"\d", tok) and re.search(r"[A-Za-z]", tok):
                    out.setdefault(tok, where)
    return out


def secret_values(fleet, hosts, ms):
    """{value: where} of everything that must never be in a document: every setting of a secret
    kind (generated ones too), every value of the fleet file under a key that names a secret or
    holds an e-mail address, what an address with a secret in it carries besides its domain, and
    what the store holds (store_values)."""
    out = {}

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, (str, int)) and not isinstance(v, bool) and _SECRET_KEY.search(str(k)) and len(str(v)) >= _MIN:
                    out.setdefault(str(v), ".".join(path + [str(k)]))
                if isinstance(v, str) and _SECRET_URL.search(str(k)):
                    try:
                        u = urllib.parse.urlsplit(v)
                    except ValueError:
                        continue
                    host = (u.hostname or "").lower()
                    sub = host[:-len(_domain(host))].rstrip(".") if host and not _is_address(host) else ""
                    for part in [u.path.strip("/"), u.query, u.username or "", u.password or "", sub] + sub.split("."):
                        if len(part) >= _MIN:
                            out.setdefault(part, ".".join(path + [str(k)]))
                walk(v, path + [str(k)])
        elif isinstance(node, list):
            for i, v in enumerate(node):
                if isinstance(v, str) and path and _SECRET_KEY.search(path[-1]) and len(v) >= _MIN:
                    out.setdefault(v, ".".join(path))
                walk(v, path + [str(i)])
        elif isinstance(node, str):
            for mail in _MAIL.findall(node):
                if len(mail) >= _MIN:
                    out.setdefault(mail, ".".join(path))
    walk(fleet.raw, [])
    for h in hosts.values():
        for m in h.modules:
            try:
                settings = ms.get(m).settings
            except (KiwiError, AttributeError, KeyError):
                continue
            for s in settings:
                v = (h.module_settings.get(m) or {}).get(s.key)
                if s.type == "secret" and isinstance(v, str) and len(v) >= _MIN:
                    out.setdefault(v, "%s.%s.%s" % (h.name, m, s.key))
    for v, where in store_values(fleet).items():
        out.setdefault(v, where)
    return out


def leaks(docs, secrets):
    """[(file, where the value comes from)] of every secret value a document shows."""
    return [(name, where) for name, text in sorted(docs.items()) for value, where in secrets.items() if value in text]


def checked(fleet, roles, ms, status=None):
    """{checks, score}: each measure the rules ask for, checked against the network (conformity.py). `status`: what the last
    `status --porcelain` said; without it, nothing the machines would have to prove counts as met."""
    from . import conformity
    hosts = _resolve(fleet, roles, ms)
    with riseup.offline():
        facts = gather(fleet, roles, ms, hosts=hosts)
    found = _checks(fleet, roles, ms, facts, hosts, status)
    return {"checks": found, "score": conformity.score(found)}


def _checks(fleet, roles, ms, facts, hosts, status=None):
    from . import auditchain, cli, conformity, store as storemod
    st = storemod.Store.for_fleet(fleet.path)
    log = os.path.join(fleet.dir, "control", "audit.jsonl")     # (the control node's: not on a controller)
    audit = auditchain.verify(log, auditchain.keys(fleet.dir)) if os.path.isfile(log) else None
    acc = fleet.resolve_path("secrets/accounts")
    people = os.path.isdir(acc) and any(f.endswith("-control-page.json") for f in os.listdir(acc))
    new = cli.not_installed(fleet, status)
    return conformity.checks(facts, hosts, fleet, pq=st.exists() and st.pq(), audit=audit, people=people, new=new,
                             proof=recovery.proof(fleet, roles, ms, hosts, status, new=new))


def make(fleet, roles, ms, lang, now=None, status=None):
    """{file name: Markdown}, checked: never made with a machine whose parts are not known, nor with
    a document that would show a secret or an address. `status`: what the last `status --porcelain` said."""
    from . import cli
    hosts = _resolve(fleet, roles, ms)
    with riseup.offline():
        broken = unresolved(fleet, roles, ms, hosts)
    if broken:
        name, why = broken[0]
        raise KiwiError("the apps of %s could not be worked out (%s). The documents would leave them out: "
                        "nothing was written. Correct its settings first%s"
                        % (name, why, "" if len(broken) == 1 else "; also %s" % ", ".join(n for n, _w in broken[1:])))
    facts = gather(fleet, roles, ms, now, hosts)
    facts["proof"] = _seen(recovery.proof(fleet, roles, ms, hosts, status, new=cli.not_installed(fleet, status)))
    docs = write(facts, lang, _checks(fleet, roles, ms, facts, hosts, status))
    found = leaks(docs, secret_values(fleet, hosts, ms))
    if found:
        raise KiwiError("a document would show a secret (%s in %s): nothing was written. This is a fault of "
                        "kiwi-server; please report it" % (found[0][1], found[0][0]))
    shown = [(name, a) for name, text in sorted(docs.items()) for a in addresses(text)]
    if shown:
        raise KiwiError("a document would show an address (%s): nothing was written. This is a fault of "
                        "kiwi-server; please report it" % shown[0][0])
    return docs


def zipped(docs, folder):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in sorted(docs.items()):
            info = zipfile.ZipInfo("%s/%s" % (folder, name), date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, text.encode())
    return buf.getvalue()


def archive_name(lang, now=None):
    now = now or util.local(time.time())
    return "%s-%s-%s.zip" % (FOLDER[lang], now.strftime("%Y-%m-%d"), lang)


def cmd(args):
    """`kiwi-server compliance <fleet> [--status FILE] [--lang de|en] [--out DIR | --zip FILE]`."""
    import sys
    fleet, roles, ms = load(args.fleet)
    status = recovery.read_status(args.status) if getattr(args, "status", None) else None
    if getattr(args, "checks", False):      # the measures checked live (conformity.py), as JSON
        print(json.dumps(checked(fleet, roles, ms, status)))
        return 0
    lang = args.lang or "de"
    docs = make(fleet, roles, ms, lang, status=status)
    if args.zip:
        data = zipped(docs, archive_name(lang)[:-4])
        if args.zip == "-":
            sys.stdout.buffer.write(data)
            sys.stdout.flush()
            return 0
        util.write_bytes(args.zip, data, 0o644)
        util.say("%d documents for audits in %s: drafts, for your data protection officer, tax advisor or "
                 "security officer to check and complete" % (len(docs), util.shown_path(os.path.abspath(args.zip))))
        return 0
    out = os.path.abspath(args.out or FOLDER[lang])
    os.makedirs(out, exist_ok=True)
    for name, text in docs.items():
        util.write_text(os.path.join(out, name), text, 0o644)
    util.say("%d documents for audits in %s: drafts, for your data protection officer, tax advisor or "
             "security officer to check and complete" % (len(docs), util.shown_path(out)))
    return 0
