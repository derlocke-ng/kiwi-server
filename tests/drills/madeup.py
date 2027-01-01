"""A made-up network for looking at the control page and the app: four machines that are fine,
two that want a look, one that does not answer, one that is asleep (it runs only on demand).
What `kiwi-server list` and `status` would say about them (`--porcelain`), and a fleet file
with the same machines.

Its domain is `.example`, which resolves nowhere: the app and the page look at their network's
services by name (is this computer on the VPN, does a page answer), and until 2 Dec 2026 this
network's names were `sorbet.home`, `papaya.home` …, which are real machines where the previews run.

KIWI_PREVIEW_TWO=1: a second master in use, gelato, with a range of its own for phones
(docs/design/one-address.md): every machine and device has its one address on both. KIWI_PREVIEW_TWO=failover: sorbet, the first, does not
answer, and the desktop's agent says its Internet goes through gelato.
KIWI_PREVIEW_BROKE=1: papaya's Paperless stays down, its restore broke off.
KIWI_PREVIEW_SELF=on|update|stuck: quince's Self-unlock is on, on for its update, or its key slot did not go.
KIWI_PREVIEW_WELL=1: nothing is wrong: every machine and service answers, every backup is of last night.
KIWI_PREVIEW_ALONE=1: a network without accounts, for one admin: papaya has no accounts app.
KIWI_PREVIEW_WAIT=NAME: that machine waits for unlock at boot (Disk unlock, its page, Overview, Machines).
KIWI_PREVIEW_PAUSE=1: Pause automatic unlock is on.
KIWI_PREVIEW_ME=mira: a network where admins have accounts, on mira's computer (else: one password, "admin").
KIWI_PREVIEW_STORE=closed: with it, the control node's secret store is closed.
KIWI_PREVIEW_ONE=pixel: with it, that device is the only admin's only one.
KIWI_PREVIEW_ROWS=1: rows that state a setting (514 step 2): lime's warning that its disk is not encrypted is muted, kumquat's
disk opens with its LUKS password only, guava is suspended by its window until 07:00 (no Wake-on-LAN).
KIWI_PREVIEW_MANY=1: a company's size, 72 machines more at five sites and 350 devices. KIWI_PREVIEW_MANY=300: the large network of the long
lists (backlog 396): 20 masters, 300 machines at forty sites, 2000 people, 600 devices."""
import os
import time
import json
import sys

GB = 1048576


class Login:
    """Somebody's login at the control node, for the window that draws its places (NodeView): what kiwiserver.ui makes of this network."""
    name = person = "jonas"
    role = "operator"

    def __init__(self, gui, win):
        import types
        import urllib.parse
        self.gui, self.net, self.ended, self.posted = gui, win.ui_net(), 0, []
        self.api = types.SimpleNamespace(u=urllib.parse.urlsplit("https://control.example"), timeout=60)

    def get(self, path):
        if path == "/api/areas":
            return {"nav": [{"to": to, "title": t, "icon": i, "group": g} for to, t, i, g in self.gui.areasmod.NAV if to != "/controllers"]}
        if path.startswith("/api/jobs/"):
            return {"text": "one line\n"} if path.endswith("/log") else {"action": "check", "state": "ok", "hosts": ["papaya"]}
        raise RuntimeError("nothing asks for %s" % path)

    def place(self, path, by_itself=False):
        ui = self.gui.uimod
        place = {"/": lambda: ui.home(self.net), "/machines": lambda: ui.machines(self.net), "/services": lambda: ui.services(self.net, time.time()),
                 "/hosts/papaya": lambda: ui.machine_place(self.net, "papaya")}.get(path.partition("?")[0])
        if place is None:
            return None
        return {"place": place(), "said": "", "here": path, "acts": {"/machines": {"href": "/machines", "type": "page"},
                                                                    "run:check:": {"post": "/run", "fields": {"action": "check"}, "type": "job"}}}

    def post(self, path, fields=None):
        self.posted.append((path, fields))
        return "/jobs/7"

    def used(self):
        return True

    def locked(self):
        return False

    def lock(self):
        pass

    def end(self):
        self.ended += 1


GIB = 1 << 30
OFFSITE_RUNS = {"clock": {"result": "clock", "copied": 34 * GIB, "total": 61 * GIB, "used": 35 * GIB, "size": 50 * GIB},
                "done": {"result": "done", "copied": 61 * GIB, "total": 61 * GIB, "used": 41 * GIB, "size": 50 * GIB},
                "near": {"result": "done", "copied": 61 * GIB, "total": 61 * GIB, "used": 46 * GIB, "size": 50 * GIB},
                "full": {"result": "full", "copied": 48 * GIB, "total": 61 * GIB, "used": 49 * GIB, "size": 50 * GIB}}


def facts(load, cpus, mem, disks, running, backup=None, up=400000, drives=None):
    f = {"applied": "2026-11-15T06:10:00+00:00", "role_failed": "", "box": "", "mac": "", "lan": "", "wol": "g pumbg", "wolcards": "", "kernel": "6.17.7-200.fc43.x86_64", "kernel_stuck": None, "clock_synced": True,
         "clock_back": None, "fragmented": None, "skew": 0, "reboot": False, "reboot_age": None, "update_postponed": "", "update_missed": [], "went_back": [], "failed_units": [], "secureboot_ca_missing": False, "kiwi_units": [{"name": "kiwi-stack-update", "active": "inactive", "sub": "dead"}, {"name": "kiwi-runbook", "active": "inactive", "sub": "dead"}], "runtime": "podman", "opened": {}, "partner_masters": {},
         "os": "Fedora CoreOS 43", "uptime": up, "load": [load, load, load], "cpus": cpus,
         "memory": {"total": mem[0] * GB, "available": int((mem[0] - mem[1]) * GB)},
         "disks": [{"mount": m, "size": s * GB, "used": int(u * GB)} for m, s, u in disks],
         "running": running, "expected": running, "services": [], "asleep": [], "kept_down": [], "asks": None}
    if backup is not None:
        f["backup"] = {"last": 1, "age": backup, "held": "", "copies": []}
    if drives:                              # (facts.disks_of: each whole disk the machine has)
        f["drives"] = drives
    return f


PAPAYA_DRIVES = [
    {"name": "nvme0n1", "path": "/dev/nvme0n1", "id": "/dev/disk/by-id/nvme-Samsung_SSD_980_250GB_S64", "size": 250059350016,
     "model": "Samsung SSD 980 250GB", "tran": "nvme", "usb": False, "is": "system", "mounts": ["/sysroot", "/var"], "holds": [{"name": "", "type": "part", "fstype": "crypto_LUKS"}]},
    {"name": "sda", "path": "/dev/sda", "id": "/dev/disk/by-id/ata-ST2000DM008-2UB102_ZK20", "size": 2000398934016,
     "model": "ST2000DM008-2UB102", "tran": "sata", "usb": False, "is": "data", "mounts": ["/var/mnt/data"], "holds": [{"name": "", "type": "part", "fstype": "crypto_LUKS"}]},
    {"name": "sdb", "path": "/dev/sdb", "id": "/dev/disk/by-id/ata-WDC_WD40EFPX-68C6CN0_WX12", "size": 4000787030016,
     "model": "WDC WD40EFPX-68C6CN0", "tran": "sata", "usb": False, "is": "empty", "mounts": []},
    {"name": "sdc", "path": "/dev/sdc", "id": "/dev/disk/by-id/usb-SanDisk_Ultra_4C53", "size": 32017047552,
     "model": "SanDisk Ultra", "tran": "usb", "usb": True, "is": "usb", "mounts": []}]


def disks():
    """What `kiwi-server disks NETWORK papaya --porcelain` answers: the disks above as they are when they are looked at, one
    of them empty, one with files that can be kept, one with two partitions that can only be erased. The words are datadisk's."""
    from kiwiserver import datadisk
    mounts = [["/dev/disk/by-id/ata-ST2000DM008-2UB102_ZK20", "/var/mnt/data", "xfs", True]]
    more = [{"name": "sdd", "path": "/dev/sdd", "id": "/dev/disk/by-id/ata-ST4000VN008-2DR166_ZDH1", "size": 4000787030016, "model": "ST4000VN008-2DR166",
             "serial": "ZDH1", "tran": "sata", "usb": False, "is": "has-data", "mounts": [], "parts": 1, "table": "gpt", "mark": "0da67a461f7d003c",
             "holds": [{"name": "sdd1", "type": "part", "fstype": "xfs", "label": "archive", "size": 4000785960960, "uuid": "66666666-0001"}]},
            {"name": "sde", "path": "/dev/sde", "id": "/dev/disk/by-id/ata-CT1000MX500SSD1_2045E4", "size": 1000204886016, "model": "CT1000MX500SSD1",
             "serial": "2045E4", "tran": "sata", "usb": False, "is": "has-data", "mounts": [], "parts": 2, "table": "gpt", "mark": "5b1c9a7734e0d2f1",
             "holds": [{"name": "sde1", "type": "part", "fstype": "vfat", "label": "EFI", "size": 536870912, "uuid": "66666666-0002"},
                       {"name": "sde2", "type": "part", "fstype": "ext4", "label": "photos", "size": 999666966528, "uuid": "66666666-0003"}]}]
    drives = [dict(d, serial=d["id"].rsplit("_", 1)[-1]) for d in PAPAYA_DRIVES if not d["usb"]] + more
    for d in drives:
        can, why = datadisk.ways(d, mounts)
        d.update(ways=can, why=why, title=datadisk.title(d), what=datadisk.what_is_on(d), type_name=datadisk.name_of(d),
                 at=datadisk.place(mounts) if can else "", plain="", keyed="tang", says={w: datadisk.said(d, mounts, w, plain="", keyed="tang") for w in can},
                 lines={w: datadisk.line_of(w, datadisk.place(mounts), "", "tang") for w in can})
    def size(n):                            # (lsblk's SIZE)
        for unit in "KMGT":
            n /= 1024.0
            if n < 1024:
                return ("%.1f" % n).rstrip("0").rstrip(".") + unit
    # its block devices as `lsblk` names them (cli.cmd_disks): each whole disk and its partitions; a filesystem that is not
    # mounted has the line that makes it a data disk as it is. Left out: the opened volumes of the two encrypted disks in use.
    here = {"nvme0n1": [("nvme0n1p3", 402653184, "ext4", "boot", "66666666-00a3", "/boot"), ("nvme0n1p4", 249520193024, "crypto_LUKS", "", "66666666-00a4", "")]}
    rows = []
    for d in drives:
        rows.append({"NAME": d["name"], "SIZE": size(d["size"]), "TYPE": "disk", "FSTYPE": "crypto_LUKS" if d["is"] == "data" else "",
                     "LABEL": "", "UUID": "66666666-00a0" if d["is"] == "data" else "", "MOUNTPOINT": ""})
        rows += [{"NAME": n, "SIZE": size(b), "TYPE": "part", "FSTYPE": f, "LABEL": lab, "UUID": u, "MOUNTPOINT": at} for n, b, f, lab, u, at in here.get(d["name"], [])]
        rows += [{"NAME": h["name"], "SIZE": size(h["size"]), "TYPE": h["type"], "FSTYPE": h["fstype"], "LABEL": h["label"], "UUID": h["uuid"],
                  "MOUNTPOINT": ""} for h in d.get("holds") or []]
    for r in rows:
        if datadisk.keep_line(r):
            r["mounts"] = datadisk.keep_line(r)
    return {"host": "papaya", "disks": rows, "mounts": mounts, "drives": drives}


MACHINES = [
    ("sorbet", "master", ["vpn-client", "vpn-server", "dns", "reverse-proxy", "backup"], ["wg", "pihole"], "ok", [],
     facts(0.21, 2, (4, 1.3), [("/var", 60, 14)], 9, 7 * 3600)),
    ("papaya", "node", ["vpn-client", "reverse-proxy", "cloud", "vault", "immich", "paperless", "gateway", "backup", "backup-server", "control", "accounts", "netboot"] + (["accounts-public"] if os.environ.get("KIWI_SHOTS_PUBLIC") else []),
     ["cloud", "vault", "photos", "paperless", "control", "id"], "ok", [], facts(0.9, 4, (16, 9.2), [("/var", 230, 61), ("/var/mnt/data", 1800, 1210)], 21, 5 * 3600, drives=PAPAYA_DRIVES)),
    ("lychee", "node", ["vpn-client", "reverse-proxy", "portainer", "backup-server", "tang", "backup"], ["portainer"], "ok", [],
     facts(0.1, 2, (4, 1.1), [("/var", 480, 395)], 6, 6 * 3600)),
    ("quince", "node", ["vpn-client", "reverse-proxy", "vault", "gateway", "backup"], ["vault"], "warn",
     [{"level": "warn", "text": "backup 3 days old", "key": "backup-old", "line": "The last one was 3 days ago",
       "hint": "Backups: Back up now at this machine, and check whether its backup server answers.",
       "actions": [{"label": "Backups", "page": "/backups", "app": "backups"}]}], facts(0.4, 2, (4, 3.5), [("/var", 60, 51)], 5, 3 * 86400 + 4000)),
    ("medlar", "node", ["vpn-client", "reverse-proxy", "git", "onion", "tang"], ["git"], "down",
     [{"level": "bad", "text": "Unreachable.", "key": "unreachable",       # (with its button, as the real look says it)
       "actions": [{"label": "Recovery plan", "page": "/recovery", "app": "recovery"}]}], {}),
    ("kumquat", "node", ["vpn-client", "reverse-proxy", "backup"], [], "ok", [],
     facts(0.2, 2, (2, 0.9), [("/var", 40, 12)], 3, 4 * 3600)),
    ("lime", "node", ["vpn-client", "dns", "reverse-proxy", "gateway", "tang", "backup"], ["pihole"], "warn",
     [{"level": "warn", "text": "disk not encrypted: readable by whoever has it", "key": "disk-plain",
       "hint": "Rebuild it with encryption when it suits you, or mute this warning in its settings."}],
     facts(0.05, 4, (2, 0.7), [("/var", 29, 9)], 5, 8 * 3600)),
    # off on purpose (on_demand): `status` says asleep, with no problem. The app had no word for
    # that state and its look at every machine stopped on it (1 Dec 2026)
    ("guava", "node", ["vpn-client", "reverse-proxy", "ai"], ["ai"], "asleep", [], {}),
]
ASLEEP = "off: on demand"       # as cli.py's status says it
UPDATES = {"enabled": True, "days": ["Sun"], "time": "03:30", "length_minutes": 90}  # each one's update window, as listed
# KIWI_PREVIEW_STANDBY: apps with a warm standby; =overlap: quince keeps a time of its own that meets papaya's (the control node);
# lychee, which keeps its vault ready, starts when quince's window ends
READY = {"medlar": {"git": "kumquat", "onion": "kumquat"}, "quince": {"vault": "lychee"}}


def planned():
    """The maintenance windows of the made-up fleet file as kiwi-server works them out (windows.py): {machine: entry}."""
    _facts()
    import yaml
    from kiwiserver import windows
    return windows.from_data(yaml.safe_load(fleet_yaml()))


# a company's size (docs/design/ui.md): KIWI_PREVIEW_MANY=1 adds 72 machines at five sites, and 350 devices. A number above 1:
# that many machines at forty sites, 20 masters, 2000 people and 600 devices (300, for the design of long lists)
SITES = (("Main building", 30), ("IT department", 10), ("Building 2", 10), ("Building 3", 2), ("China HQ", 20))
LARGE = int(os.environ["KIWI_PREVIEW_MANY"]) if os.environ.get("KIWI_PREVIEW_MANY", "").isdigit() and int(os.environ["KIWI_PREVIEW_MANY"]) > 1 else 0
CITIES = ("Berlin Hamburg Munich Cologne Frankfurt Stuttgart Dortmund Leipzig Dresden Nuremberg Vienna Graz Linz Zurich Basel Geneva Paris Lyon "
          "Toulouse Nantes Madrid Valencia Seville Lisbon Porto Rome Turin Naples Warsaw Krakow Prague Brno Oslo Bergen Stockholm Uppsala "
          "Helsinki Tampere Dublin Rotterdam").split()
if LARGE:
    SITES = tuple((c, LARGE // 40 + (1 if i < LARGE % 40 else 0)) for i, c in enumerate(CITIES))
MASTERS = tuple(("%s-master" % c.lower()[:4], c) for c in CITIES[:19]) if LARGE else ()        # (sorbet is the twentieth)
ODD = {3: ("warn", [{"level": "warn", "key": "reboot-waits", "text": "an update has waited 16 days for a reboot", "line": "An update has waited 16 days"}], {}),
       11: ("down", [], {"locked": True}), 17: ("down", [], {}), 23: ("asleep", [], {}),
       34: ("down", [], {"stage": "installing", "story": "Its install media were made 12 minutes ago and it has not answered since."}),
       41: ("bad", [{"level": "bad", "key": "service", "part": "cloud", "text": "Files (Nextcloud): nextcloud-aio-apache is not running"}], {}),
       58: ("warn", [{"level": "warn", "key": "disk-full", "text": "/var is 86 % full", "line": "System disk: 86 % used"}], {})}
PARTS = (["dns"], ["cloud", "backup"], ["git"], ["backup-server"], ["immich", "backup"], ["gateway", "dns"])


# Where the machines report from, as sums of their router's card and their own (made up): papaya and
# lime see the site's router; quince sees lime's card (lime is the home's gateway); kumquat and lychee
# see the router at the friend's. lychee's settings say home: it was carried over there, and is listed
# there ("moved here"). annas-laptop is at home, the pentest stick last reported from the friend's.
HOME, FRIEND, LIME, HOSTER = "a1" * 8, "f2" * 8, "c3" * 8, "d4" * 8
PLACES = {"sorbet": (HOSTER, "e5" * 8), "papaya": (HOME, "b6" * 8), "lime": (HOME, LIME), "quince": (LIME, "a7" * 8),
          "kumquat": (FRIEND, "c8" * 8), "lychee": (FRIEND, "d9" * 8)}


def many(hosts, said):
    for i, (name, site) in enumerate(MASTERS):
        hosts.append({"name": name, "hostname": name + ".example", "role": "master", "modules": ["vpn-client", "vpn-server", "dns", "reverse-proxy"], "phase": "applied",
                      "site": site, "sites": [], "site_labels": {}, "vpn_ip": "10.%d.0.1" % (100 + i), "next": "", "errors": [], "target": "ucore",
                      "provider": "", "address": "198.51.100.%d" % (10 + i), "logins": [], "wg_host": name + ".example"})
        said.append({"host": name, "target": "core@%s.example" % name, "ok": i != 7, "state": "down" if i == 7 else "ok", "problems": [], "notes": [],
                     "facts": {} if i == 7 else facts(0.2 + i / 20, 4, (8, 2 + i % 4), [("/var", 120, 30 + i)], 5), "output": ""})
    n = 0
    for site, count in SITES:
        for i in range(count):
            name = "%s%02d" % (site.lower()[:4] if LARGE else "".join(w[0] for w in site.lower().split())[:2].ljust(2, "x"), i + 1)
            modules = PARTS[n % len(PARTS)]
            state, problems, more = ODD.get(n % 97 if LARGE else n, ("ok", [], {}))
            hosts.append({"name": name, "hostname": name + ".example", "role": "node", "modules": modules, "phase": "applied", "site": site,
                          "sites": ["%s.%s.example" % (m, name) for m in modules if m in ("cloud", "git")], "site_labels": {},
                          "vpn_ip": "10.9.%d.%d" % (100 + n // 250, n % 250 + 2) if LARGE else "10.9.1.%d" % (n + 1), "next": "", "errors": [], "target": "ucore", "provider": "",
                          "address": "10.%d.0.%d" % (20 + len(site), 10 + i), "logins": []})
            f = facts(0.2 + (n % 7) / 10, 4, (16, 4 + n % 8), [("/var", 500, 500 * (0.86 if n == 58 else 0.2 + (n % 6) / 10))], len(modules),
                      backup=3600 * (1 + n % 30) if "backup" in modules else None) if state in ("ok", "warn", "bad") else {}
            said.append(dict({"host": name, "target": "core@%s.example" % name, "ok": state in ("ok", "warn", "bad"), "state": state,
                              "problems": [worded(p) for p in problems], "notes": [], "facts": f, "output": ""}, **more))
            n += 1


# a second master in use (KIWI_PREVIEW_TWO): its name, its range for phones, its own VPN address, and where a phone asks it
TWO = os.environ.get("KIWI_PREVIEW_TWO") or ""
SECOND = ("gelato", "10.11.0.0/16", "10.9.0.2", "10.11.0.2")


# nothing is wrong (KIWI_PREVIEW_WELL)
WELL = os.environ.get("KIWI_PREVIEW_WELL") or ""


def well(hosts, said):
    """Every machine and service up, no problem, no disk or memory near its end (KIWI_PREVIEW_WELL)."""
    f = {"medlar": facts(0.2, 4, (8, 2.4), [("/var", 230, 48)], 5, 5 * 3600), "guava": facts(0.6, 24, (64, 21.5), [("/var", 480, 212)], 3, 4 * 3600)}
    for h, w in zip(hosts, said):
        if h["name"] in f:
            w["facts"] = dict(f[h["name"]], encryption="bound", ai=ai_listing() if h.get("ai") else None, services=[
                {"name": "kn-" + m, "state": "active", "running": True, "status": "Up 4 days", "image": "", "health": "", "stack": True}
                for m in h["modules"]])
        w.update(ok=True, state="ok", problems=[], notes=[], details=[])
        x = w["facts"] = dict(w["facts"], went_back=[], services=[dict(s, health="", status=s["status"].split(" (")[0]) for s in w["facts"]["services"]])
        x["disks"] = [dict(d, used=min(d["used"], int(d["size"] * .67))) for d in x["disks"]]
        x["memory"] = dict(x["memory"], available=max(x["memory"]["available"], int(x["memory"]["total"] * .4)))
        if x.get("backup"):
            age = min(x["backup"]["age"], 8 * 3600)
            x["backup"] = dict(x["backup"], age=age, copies=[dict(c, age=age) for c in x["backup"]["copies"]])


# (admins sorts first and is not the group a new device should get: answers() names family for that)
GROUPS = (("admins", "10.9.2.0/24"), ("family", "10.9.3.0/24"), ("guests", "10.9.4.0/24"), ("staff", "10.9.32.0/19" if LARGE else "10.9.8.0/22"))


# KIWI_PREVIEW_GROUPS=1: a fifth group that blocks something, devices in several groups and in none, a change that waits for its Apply,
# and with a second master two groups with an exit each (docs/design/vpn-groups.md)
SEVERAL = bool(os.environ.get("KIWI_PREVIEW_GROUPS"))
MEMBER_OF = {"annas-phone": ["family", "staff"], "tablet": ["guests", "contractors"], "new-phone": []} if SEVERAL else {}
if SEVERAL:
    GROUPS += (("contractors", "10.9.5.0/24"),)


def devices():
    """[(name, its file's text)]: three at home; with KIWI_PREVIEW_MANY 350 more, most of them staff.
    The keys are words, not keys."""
    def conf(addr, split=False):
        if TWO:         # one config with both masters: its one address, the Internet through the first
            return ("[Interface]\nPrivateKey = made-up\nAddress = %s/16\nDNS = 10.9.0.1, %s\n\n[Peer]\nPublicKey = made-up\n"
                    "AllowedIPs = %s\nEndpoint = sorbet.example:51820\n\n[Peer]\nPublicKey = made-up-too\nAllowedIPs = %s\n"
                    "Endpoint = %s.example:51820\n" % (addr, SECOND[3], "10.9.0.0/16" if split else "0.0.0.0/0, ::/0",
                                                       SECOND[1], SECOND[0]))
        return ("[Interface]\nPrivateKey = made-up\nAddress = %s/32\nDNS = 10.9.0.1\n\n[Peer]\nPublicKey = made-up\n"
                "AllowedIPs = %s\nEndpoint = sorbet.example:51820\n" % (addr, "10.9.0.0/16" if split else "0.0.0.0/0, ::/0"))
    out = [("annas-phone", conf("10.9.3.2")), ("laptop", conf("10.9.3.3", True)), ("tablet", conf("10.9.4.2"))]
    if SEVERAL:
        out += [("new-phone", conf("10.9.239.2")), ("old-laptop", conf("10.9.0.44"))]
    if os.environ.get("KIWI_PREVIEW_MANY"):
        for i in range(600 if LARGE else 350):
            kind = ("laptop", "phone", "desk", "tablet")[i % 4]
            out.append(("%s-%03d" % (kind, i + 1), conf("10.9.%d.%d" % ((32 if LARGE else 8) + i // 250, 2 + i % 250), kind == "desk")))
    return out


def phone_code(name, group=""):
    """What `kiwi-server control add FLEET phone NAME --manage --porcelain` would say: the phone's one QR code
    (addone.phone_link) with a made-up invite and a one-time VPN config whose keys are words."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
    from kiwiserver import addone, qr
    config = ("[Interface]\nPrivateKey = made-up\nAddress = 10.9.2.9/32\nDNS = 10.9.0.1\n\n[Peer]\nPublicKey = made-up\n"
              "AllowedIPs = 10.9.0.0/16\nEndpoint = sorbet.example:51820\n")
    code = "madeupinvitecode0000.1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d"           # its CA's mark: 32 hex digits
    link = addone.phone_link("https://control.papaya.example", code, name, group, config)
    return {"kind": "phone", "name": name, "link": link, "qr": qr.svg(link), "until": time.time() + 900, "vpn": True}


def invite():
    """What `kiwi-server control invite FLEET --porcelain` would say: a made-up invite link and its picture."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
    from kiwiserver import qr
    link = "https://control.papaya.example/#join=madeupinvitecode0001.1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d"
    return {"link": link, "qr": qr.svg(link)}


CONTROLLERS = ("desktop", "office-laptop", "bens-pixel", "control", "recovery")      # the store's names (control controllers)
CONTROLLER_KINDS = {"desktop": "computer", "office-laptop": "computer", "bens-pixel": "phone"}


def open_invites():
    """The controller invites out on the made-up control node (control invites --porcelain; the page's invites_out)."""
    now = time.time()
    return [{"id": "a1b2c3d4e5f6", "for": "annas-pixel", "by": "admin", "made": now - 120, "expires": now + 780, "phone": True},
            {"id": "0f9e8d7c6b5a", "for": "work-laptop", "by": "admin", "made": now - 300, "expires": now + 600, "phone": False}]


def page_clients(machine):
    """Three people's computers and what their agents said: a desktop on its own box, a pentest
    system on MACHINE's hardware, a laptop that is away. ({name: block}, {name: report}, MACHINE's box)."""
    box = "5f0c1e9a7b2d4c68"
    said = {
        "desk": "box 0d9e8f7a6b5c4d3e\nos Bluefin (Version: 43.20261126)\nhostname desk\nvpn wg0 10.9.0.40/32\ncrypt 1\nclevis 1\nupdates staged\nagent 3\nplace %s\n" % HOME
                + ("vpn wg0-b 10.9.0.40/32\nexit %s\nexit_via %s\nagent 48\n" % (("b", SECOND[3]) if TWO == "failover" else ("a", "10.9.0.1"))
                   if TWO else ""),
        "pentest-1": "box %s\nos Kali GNU/Linux Rolling\nhostname kali\nvpn kiwi-pentest 10.9.8.2/32\ncrypt 1\nclevis 0\nupdates 37\nagent 1\nplace %s\n" % (box, FRIEND),
        "laptop": "box 1a2b3c4d5e6f7a8b\nos Debian GNU/Linux 13 (trixie)\nhostname laptop\ncrypt 1\nclevis 1\nupdates 0\nagent 1\n",
    }
    return {n: ({"kind": "managed"} if n == "laptop" else {}) for n in said}, said, box


def self_until(hours):
    """When Self-unlock ends, turned on just now for so many hours."""
    return int(time.time()) + hours * 3600


def nbde():
    """Disk unlock's rows, as `kiwi-server unlock --porcelain` gives them (unlock.picture): who unlocks which machine's disk and
    when. Made up as a good example (the brief of 25 Dec 2026): every disk encrypted, no Tang server on a plain disk, one machine On
    demand, one by Boot SSH from the control node, a master in RAM. KIWI_PREVIEW_PAUSE=1: Pause automatic unlock is on. KIWI_PREVIEW_RAM=alone:
    no control node, so nothing sets the master in RAM up again. KIWI_PREVIEW_TANG_OFF=1: lime's Tang server is switched off."""
    from kiwiserver import unlock
    paused = bool(os.environ.get("KIWI_PREVIEW_PAUSE"))
    tang = lambda ring, server, path="the LAN": {"ring": ring, "server": server, "path": path, "on": True}   # noqa: E731

    def machine(name, rings=(), threshold=1, at_boot="automatic", **more):
        r = dict(name=name, way="by itself" if rings else "by a person", rings=list(rings), threshold=threshold if rings else 0,
                 at_boot=at_boot, acts="planned" if paused and at_boot == "automatic" else at_boot, paused=paused, off=False,
                 by_control=False, minutes=5, over_ssh=True, luks_kept=True, leash=False, emergency=threshold > 1, tunnel=False,
                 openers=[], needs=[], power_cut="opens", refill="papaya", is_control=False,
                 # (what its row's controls set: unlockset.py, as its Settings tab has them)
                 target="ucore", ssh=True, ssh_from=[], ssh_nets=[["10.8.0.0/16", "VPN"], ["192.168.1.0/24", "Its LAN"]],
                 leash_min=0, leash_can=bool(rings))
        r.update(more)
        return r
    rows = [
        dict(name="sorbet", way="in RAM", rings=[], needs=[], power_cut="empty", refill="papaya", at_boot="automatic", acts="automatic",
             paused=paused),
        machine("papaya", [tang("lychee-tang", "lychee"), tang("lime-tang", "lime")], is_control=True),
        machine("lychee", [tang("lime-tang", "lime"), tang("medlar-tang", "medlar")], threshold=2,
                serves=[dict(ring="lychee-tang", on=True, unlocks=["papaya", "quince"], alone=[], plain=False, rented=False)]),
        machine("quince", [tang("lychee-tang", "lychee"), tang("lime-tang", "lime")], at_boot="on-demand"),
        machine("lime", [tang("lychee-tang", "lychee")],
                serves=[dict(ring="lime-tang", on=True, unlocks=["lychee", "papaya", "quince"], alone=["lychee"], plain=False, rented=False)]),
        machine("medlar", [], by_control=True,
                serves=[dict(ring="medlar-tang", on=True, unlocks=["lychee"], alone=["lychee"], plain=False, rented=False)]),
    ]
    if LAPTOPS in ("private", "public", "away", "hours"):
        rows[4]["serves"][0]["public"] = {"on": LAPTOPS != "private", "why": "", "masters": ["sorbet"]}
    if os.environ.get("KIWI_PREVIEW_RAM") == "alone":      # no control node: nothing sets sorbet up again, nobody sends a password
        for r in rows:
            r.update(refill="", is_control=False, by_control=False)
    if os.environ.get("KIWI_PREVIEW_TANG_OFF"):             # lime's Tang server switched off: lychee needs it, and waits for you
        for r in rows:
            for x in r.get("rings") or []:
                x["on"] = x["on"] and x["ring"] != "lime-tang"
            for x in r.get("serves") or []:
                x["on"] = x["on"] and x["ring"] != "lime-tang"
            if r["name"] == "lychee":
                r.update(off=True, power_cut="you")
    for r in rows:
        if r.get("acts", "automatic") != "automatic" and r["way"] != "in RAM":
            r["power_cut"] = "you"
        r["chip"], r["line"] = unlock.by(r)
        r["more"] = unlock.more(r) if r["way"] != "in RAM" else ""
        r["self_unlock"] = {"updates": r["name"] == "papaya", "hours": 8, "can": r["way"] != "in RAM"}
        r["attention"] = False
    return rows


LAPTOPS = os.environ.get("KIWI_PREVIEW_LAPTOPS", "")
#   KIWI_PREVIEW_LAPTOPS=home: PCs and laptops with Kiwi Agent whose disks lime's Tang server unlocks (annas-laptop On demand); =private: the
#   same, and lime's Tang server can be made publicly available; =public: it is, for laptops away from home; =waits, =away: annas-laptop
#   waits for unlock, at home or away from home; =hours: it is Automatic away from home for 8 h


def laptop_blocks():
    """What fleet.yaml says of them (clients: NAME: ...)."""
    if not LAPTOPS:
        return {}
    u = lambda **k: {"unlock": dict({"rings": ["lime-tang"]}, **k)}         # noqa: E731
    return {"annas-laptop": u(at_boot="on-demand", **({"away": "on-demand"} if LAPTOPS in ("public", "away", "hours") else {})),
            "berts-laptop": u(**({"away": "automatic"} if LAPTOPS in ("public", "away", "hours") else {})), "carlas-laptop": u(), "office-pc": dict(u(), kind="managed")}


def laptop_rows():
    """The same as their agents and the control node say it (control.clients), one a name."""
    if not LAPTOPS:
        return {}
    from kiwiserver import away
    on, out, now = LAPTOPS in ("public", "away", "hours"), {}, time.time()
    running = {"annas-laptop": {"until": -(-(int(now) + 8 * 3600) // 60) * 60, "by": "mira"}} if LAPTOPS == "hours" else {}
    for n, b in laptop_blocks().items():
        f = {"hostname": n, "os": "Debian 13", "vpn": [{"link": "kiwi-home"}], "crypt": 1, "clevis": 1, "unlock": "bound", "bound_to": "0123456789ab",
             "updates": "none-staged", "agent": "74", "chassis": "desktop" if n.endswith("-pc") else "laptop", "place": HOME, "profile": "1f3a9c2"}
        a = {"set": away.setting(b), "why": "", "part": "lime-tang-public", "server": "lime"}
        out[n] = {"name": n, "state": "on", "seen": now - 40, "facts": f, "kind": b.get("kind") or "device",
                  "away": dict(away.shown_now({n: a}, running)[n], bound=True, full=False, start=False) if on else None}
    if LAPTOPS in ("waits", "away"):
        out["annas-laptop"].update(state="away", seen=now - 9 * 3600, waits=True, waits_away=LAPTOPS == "away")
    return out


def unlock_pcs():
    """PCs and laptops on Disk unlock (unlock.pcs_now)."""
    from kiwiserver import unlock
    rows = [{"name": n, "groups": [], "acts": b["unlock"].get("at_boot") or "automatic", "rings": [{"ring": "lime-tang", "server": "lime", "on": True}], "threshold": 1,
             "off": False, "minutes": 5} for n, b in sorted(laptop_blocks().items())]
    return unlock.pcs_now(rows, {}, laptop_rows())


def unlock_groups():
    """The VPN groups with PCs and laptops on Disk unlock (unlock.groups_now), with KIWI_PREVIEW_GROUPS: one On demand, one Automatic
    for some hours."""
    if not SEVERAL:
        return []
    from kiwiserver import unlock

    def pc(name, rings=1, acts="on-demand", off=False):
        return {"name": name, "rings": rings, "off": off, "acts": acts}
    rows = [{"name": "office", "at_boot": "on-demand", "members": [pc("desk-1"), pc("desk-2")]},
            {"name": "secure-dev", "at_boot": "on-demand", "members": [pc("dev-1"), pc("dev-2", off=True), pc("dev-book", rings=0)]}]
    until = -(-(int(time.time()) + 8 * 3600) // 60) * 60
    return unlock.groups_now(rows, {"office": {"until": until, "hours": 8, "by": "mira"}}, {"dev-book": {"chassis": "laptop"}})


def nbde_settings():
    """quince's and papaya's NBDE settings, as nbde() shows them: for pictures of Settings, NBDE (page and
    Kiwi Server: tests/drills/settings-section-files.py, settings-section-app-shots.py)."""
    return {"quince": {"rings": ["lychee-tang", "lime-tang"], "at_boot": "on-demand", "minutes": 10, "ssh": True},
            "papaya": {"rings": ["lychee-tang", "lime-tang"], "control": ["lime-tang"], "leash": 15, "self": "updates"},
            "lychee": {"rings": ["lime-tang", "medlar-tang"], "threshold": 2}, "lime": {"rings": ["lychee-tang"]}}


def move_plan(part, src, dst):
    """What `move FLEET PART FROM TO --porcelain` says, made up: the plan the Move page shows. A part
    the machine does not have is stopped, as the real plan stops it."""
    parts = next((m for name, _role, m, *_rest in MACHINES if name == src), [])
    name = "%s.%s.example" % (part, src)
    if part not in parts:
        return {"part": part, "from": src, "to": dst, "name": "", "carry": False, "pins": [], "kept": [], "steps": [], "notes": [],
                "stops": ["%s is not among %s's parts (%s)" % (part, src, ", ".join(parts) or "none")]}
    return {"part": part, "from": src, "to": dst, "name": name, "carry": True, "pins": ["admin_token"], "kept": [], "stops": [],
            "open": False, "closes": False,
            "steps": ["%s stops on %s, and %s makes one last backup" % (part, src, src),
                      "its 1 generated secret stays what it is, pinned to %s" % dst,
                      "the fleet file: %s and its settings move from %s to %s; it stays %s" % (part, src, dst, name),
                      "%s is applied, and gets %s's data from %s's backups" % (dst, part, src),
                      "%s is applied (the part is gone there), then every machine the change reaches" % src,
                      "%s starts a backup: from then on %s is in its own store" % (dst, part)],
            "notes": ["%s's data stays on %s's disk after the move, unused: delete it there when the part runs well on %s"
                      % (part, src, dst)]}


def _facts():
    """This checkout's kiwiserver.facts: the made-up machines' problems in the real look's words."""
    lib = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
    if lib not in [os.path.normpath(p) for p in sys.path]:
        sys.path.insert(0, lib)          # (before an installed kiwi-server, which may be older)
    from kiwiserver import facts
    return facts


def worded(p):
    """A problem with its title, line, hint and buttons, as facts.problem gives it to `status`."""
    return dict(_facts().problem(p["level"], p["text"], p["key"], p.get("line"), who=p.get("part") or ""), **p)


# what each app's module.yaml says of its login (LOGINS): (label, the site's first name, user, whose it is, signed in to with accounts, its note)
WAS_SET = "This password was set when %s first started. If someone changed it inside %s, the new one is not known here."
LOGINS = {
    "cloud": [("Files (Nextcloud)", "cloud", "admin", "shared", True, WAS_SET % (("Nextcloud",) * 2))],
    "immich": [("Photos (Immich)", "photos", "admin@photos.papaya.example", "shared", True, WAS_SET % (("Immich",) * 2))],
    "paperless": [("Documents (Paperless)", "paperless", "admin", "shared", True, WAS_SET % (("Paperless",) * 2))],
    "vault": [("Passwords (Vaultwarden)", "vault", "", "own", True, "Everyone makes their own account here. The network keeps no password for it."),
              ("Vaultwarden admin page", "vault", "", "shared", False, "The admin page asks for this token only.")],
    "git": [("Git (Forgejo)", "git", "kiwi", "shared", True, "The admin of Forgejo. Every start of the container sets this password again, so a password changed "
                                                             "inside Forgejo goes back to this one.")],
    "portainer": [("Portainer", "portainer", "admin", "shared", False, WAS_SET % (("Portainer",) * 2))],
    "dns": [("DNS server (Pi-hole)", "pihole", "", "shared", False, "Pi-hole asks for the password only.")],
    "control": [("Control page", "control", "", "own", False, "It opens with the password chosen when the page was set up. The network keeps no copy of it.")],
    "accounts": [("Accounts (Kanidm)", "id", "", "own", False, "Everyone logs in here with their own account. Accounts and admins are made under Accounts.")],
    "ai": [("Local AI (llama.cpp)", "ai", "", "program", False, "The key for its API and for its chat page, which asks for it when it opens.")],
    "backup-server": []}


def logins(name, modules, accounts):
    """A machine's logins as `list` says them, without passwords: its apps', then its console's and its disk's."""
    from kiwiserver import logins as loginsmod
    rows = [{"module": m, "label": what, "address": "https://%s.%s.example%s" % (site, name, "/admin" if what == "Vaultwarden admin page" else ""), "user": user,
             "has_password": kind != "own", "note": note, "sso": sso and accounts, "kind": "emergency" if sso and accounts and kind == "shared" else kind,
             "changed": m == "paperless" and bool(os.environ.get("KIWI_PREVIEW_CHANGED"))} for m in modules for what, site, user, kind, sso, note in LOGINS.get(m, [])]
    if name == "papaya":        # (a scanner in the hall puts its pages there)
        rows.append({"module": "sftp", "label": "File transfer (SFTP)", "address": "sftp://papaya.example:2224", "user": "scan", "has_password": True,
                     "note": "Not a web page. Open the address in a file manager, or in an SFTP program such as FileZilla.", "kind": "program", "used_by": "scanner in the hall"})
    rows += [{"module": "console", "label": "Console password", "address": "", "user": "core", "has_password": True, "kind": "emergency",
              "note": loginsmod.CONSOLE_NOTE},
             {"module": "disk", "label": "LUKS password", "address": "", "user": "", "has_password": True, "kind": "emergency", "note": loginsmod.DISK_NOTE}]
    return loginsmod.whose(rows)


def answers():
    hosts, said = [], []
    accounts = not os.environ.get("KIWI_PREVIEW_ALONE")
    for name, role, modules, sites, state, problems, f in MACHINES:
        problems = [worded(p) for p in problems]
        modules = [m for m in modules if accounts or not m.startswith("accounts")]
        hosts.append({"name": name, "hostname": name + ".example", "role": role, "modules": modules, "phase": "applied",
                      "sites": ["%s.%s.example" % (s, name) for s in sites],
                      "site_labels": {"%s.%s.example" % (s, name): label(s) for s in sites}, "vpn_ip": "10.9.0.%d" % (len(hosts) + 1),
                      "next": "", "errors": [], "target": "ucore", "provider": "", "address": "192.168.1.%d" % (30 + len(hosts)), "logins": logins(name, modules, accounts),
                      "updates": dict(UPDATES), "at_boot": "on-demand" if name == "quince" else "automatic"})
        if f:           # what a machine that answers always says, from its parts
            f = dict(f, encryption="bound", tpm2=name not in ("sorbet", "lychee"), tunnel={"container": "kn-vpn-client", "running": True, "mtu": 1376, "forward": True},
                     services=[{"name": "kn-" + m, "state": "active", "running": True, "status": "Up 4 days", "image": "",
                                "health": "", "stack": True} for m in modules[:f["running"]]])
        if f and name in PLACES:  # where it reports from (machtable.where): its router's card and its own, summed
            f = dict(f, place=PLACES[name][0], here=PLACES[name][1])
            if PLACES[name][0] != HOSTER:      # its private LAN address (a master at a hoster has none)
                f["lan"] = hosts[-1]["address"]
        said.append({"host": name, "target": "core@%s.example" % name, "ok": state not in ("down", "asleep"), "state": state, "problems": problems,
                     "notes": [ASLEEP] if state == "asleep" else [], "facts": f, "output": "",
                     "details": [{"title": "Off", "line": "Runs on demand", "info": ""}] if state == "asleep" else []})
    if os.environ.get("KIWI_PREVIEW_AWAY"):     # (Power on for several, backlog 459: three are off, quince's Wake-on-LAN too)
        wakes = {"can": True, "why": "", "line": "", "info": "", "go": "", "cli": ""}
        for h, w in zip(hosts, said):
            if h["name"] in ("guava", "medlar", "quince"):
                off = h["name"] == "quince"
                h.update(wol=not off, wake=dict(wakes, can=False, why="off", line="Wake-on-LAN is off", go="base:LAN") if off else wakes)
                w.update(ok=False, state="asleep", facts={}, problems=[], notes=["suspended"],
                         details=[{"title": "Off", "line": "Suspended", "info": ""}])
    # two game servers on lychee: one played on, one asleep until someone joins
    for h, w in zip(hosts, said):
        if h["name"] == "lychee":
            h["modules"].append("games")
            h["games"] = [{"server": "survival", "title": "Minecraft (Java)", "container": "kn-game-survival", "address": "lychee.example:25565"},
                          {"server": "doom", "title": "Zandronum", "container": "kn-game-doom", "address": "lychee.example:10666"}]
            w["facts"]["services"] += [{"name": "kn-game-survival", "state": "active", "running": True, "status": "Up 2 hours", "image": "",
                                        "health": "", "stack": True},
                                       {"name": "kn-game-doom", "state": "inactive", "running": False, "asleep": True, "status": "", "image": "",
                                        "health": "", "stack": True}]
    if os.environ.get("KIWI_PREVIEW_ASKS"):     # what the last apply asked (applyask.py): papaya's backup, quince's data (several: of two apps)
        data = {"app": "vault", "now": "docker", "sides": {"docker": {"size": "212.4 MB", "last": "2026-12-28 21:14"},
                                                           "podman": {"size": "3.1 MB", "last": "2026-10-02 08:40"}}}
        more = [dict(data, app="paste")] if os.environ["KIWI_PREVIEW_ASKS"] == "several" else []
        for name, asks in (("papaya", {"by": "", "had": "", "data": [], "backup": [{"app": "immich", "why": "no backup server answers", "stops": False}]}),
                           ("quince", {"by": "", "had": "", "data": [data] + more, "backup": []})):
            w = next(w for w in said if w["host"] == name)
            w["facts"] = dict(w["facts"], asks=asks)
            w["problems"] = _facts().asked_of(asks) + w["problems"]
    if os.environ.get("KIWI_PREVIEW_SELF"):     # Self-unlock (selfunlock.py) on quince, as its report says it
        w = next(w for w in said if w["host"] == "quince")
        on = {"stuck": {"stuck": True}, "update": {"until": self_until(1), "why": "update"}}.get(
            os.environ["KIWI_PREVIEW_SELF"], {"until": self_until(8), "why": "restart"})
        w["facts"] = dict(w["facts"], self_unlock=on)
        said_of = _facts().assess(w["facts"])
        w["problems"] = w["problems"] + [p for p in said_of[1] if p["key"] == "self-unlock-stuck"]
        w["details"] = w["details"] + [d for d in _facts().details(said_of[2]) if d["title"] == "Self-unlock"]
    if os.environ.get("KIWI_PREVIEW_WAIT"):     # it waits for unlock at boot: no report, its boot system asks its Tang servers
        w = next(w for w in said if w["host"] == os.environ["KIWI_PREVIEW_WAIT"])
        w.update(ok=False, state="down", locked=True, answered=int(time.time()) - 8 * 60,       # (its last report: "Restarted 04:12")
                 output="waiting for unlock: its boot system asks its Tang servers",
                 problems=[{"level": "bad", "text": "waiting for unlock: its boot system asks its Tang servers", "key": "locked"}],
                 notes=[], details=[])
    if os.environ.get("KIWI_PREVIEW_ROWS"):     # rows that state a setting, as the real look says them (facts.assess, details)
        on = {w["host"]: w for w in said}
        for name, f, quiet in (("lime", dict(on["lime"]["facts"], encryption="none"), ("disk-plain",)),
                               ("kumquat", dict(on["kumquat"]["facts"], encryption="key"), ())):
            _s, problems, notes = _facts().assess(f, quiet=quiet)
            shown = [d for d in _facts().details(notes) if d.get("quiet") or d["title"] == "Disk encryption"]
            on[name].update(facts=f, details=on[name]["details"] + shown,
                            problems=[p for p in on[name]["problems"] if p["key"] not in quiet])
        on["lime"]["state"] = "ok"
        on["guava"].update(notes=["suspended until 07:00 (by its clock; Wake-on-LAN wakes it earlier)"],
                           details=[{"title": "Suspended", "line": "Until 07:00", "info": "Wake-on-LAN wakes it earlier."}])
    if os.environ.get("KIWI_PREVIEW_ONE"):      # said for the control node's own machine (Control.lone_admin_device)
        w = next(w for w in said if w["host"] == "papaya")
        w["problems"] += [p for p in _facts().assess(dict(w["facts"], admin_device=os.environ["KIWI_PREVIEW_ONE"]))[1] if p["key"] == "one-admin-device"]
        w["state"] = "warn" if w["state"] == "ok" else w["state"]
    # quince's disk was opened by lychee's Tang server at its last start, as the control node says it (Control.opened)
    next(w for w in said if w["host"] == "quince")["opened"] = {"at": int(time.time()) - 5 * 60, "how": "tang", "by": ["lychee"]}
    # kumquat's fwupd offers a firmware update (firmware.py): Install firmware updates on its page and in the app
    for w in said:
        if w["host"] == "kumquat":
            w["facts"] = dict(w["facts"], fwupd=True, firmware_restart="window", firmware=[
                {"id": "a45df35ac0e948ee180fe216a5f703f32dda163f", "plugin": "uefi_capsule", "restart": True,
                 "name": "System Firmware", "version": "0.1.2", "to": "0.1.4"}])
            w["notes"] = w["notes"] + ["1 firmware update: System Firmware from 0.1.2 to 0.1.4"]
            w["details"] = w["details"] + [{"title": "Firmware updates", "line": "System Firmware", "info": ""}]
    # what kiwi-stack keeps out of their logs (facts.parse's silenced): sorbet's systemd-ssh-generator (systemd 257 in a
    # virtual machine), quince's setroubleshoot (uCore)
    silenced = {"sorbet": ("systemd-ssh-generator", "Failed to query local AF_VSOCK CID: Cannot assign requested address"),
                "quince": ("setroubleshoot", "SELinux is preventing ... (one analysis per denial; the denials stay in the audit log)")}
    for w in said:
        if w["host"] in silenced:
            w["facts"] = dict(w["facts"], silenced=[{"name": silenced[w["host"]][0], "since": "2026-12-18",
                                                     "message": silenced[w["host"]][1]}])
    # what their updates found (kiwi-stack's notes, facts.went_back_of), one of each kind: lychee's Portainer went back to
    # its earlier image; quince's Vaultwarden is not well on its new one and reports unhealthy (one row: backlog 109);
    # lime's Tang server starts its earlier image at its next start. Their problems as the real look says them
    from_update = {"lychee": ("kn-portainer", "docker.io/portainer/portainer-ce:2.33", "back", "unhealthy"),
                   "quince": ("kn-vault", "docker.io/vaultwarden/server:1.35", "kept", "unhealthy"),
                   "lime": ("kn-tang", "docker.io/padhihomelab/tang:15", "moved", "podman put the name back for kn-tang-work")}
    for w in said:
        if w["host"] in from_update and not w.get("locked") and w["facts"].get("services"):       # (one that is off or waits for unlock reports nothing)
            name, ref, kind, why = from_update[w["host"]]
            f = w["facts"] = dict(w["facts"], went_back=[{"name": name, "ref": ref, "new": "7c1e0a9b54d2" + "e" * 52,
                                                          "old": "3f86d21c0b7a" + "d" * 52, "when": "2026-11-29T03:41:12Z",
                                                          "kind": kind, "why": why}])
            if kind == "kept":
                f["services"] = [dict(x, health="unhealthy", status="Up 2 hours (unhealthy)") if x["name"] == name else x
                                 for x in f["services"]]
            w["problems"] = w["problems"] + [p for p in _facts().assess(f)[1] if p.get("target") == name]
            w["state"] = max([w["state"]] + [p["level"] for p in w["problems"]], key=("ok", "warn", "bad").index)
        # papaya's Paperless stays down: its restore broke off (KIWI_PREVIEW_BROKE)
        if w["host"] == "papaya" and os.environ.get("KIWI_PREVIEW_BROKE"):
            f = w["facts"] = dict(w["facts"], backup=dict(w["facts"]["backup"], not_back=["paperless"]))
            w["problems"] = w["problems"] + [p for p in _facts().assess(f)[1] if p["key"] == "restore-broke"]
            w["state"] = "bad"
    # the backup servers: whose backups each keeps, and papaya's offsite copy (lychee has none yet)
    stores = {"papaya": ("/var/mnt/data", 590, [("lychee", 2.1, 34), ("kumquat", 0.4, 28)], "dav.offsite.example"),
              "lychee": ("/var", 85, [("papaya", 182, 96), ("quince", 11, 40), ("sorbet", 0.2, 34)], "")}
    for h, w in zip(hosts, said):
        if h["name"] in stores:
            mount, free, kept, place = stores[h["name"]]
            w["facts"]["backup_store"] = {"mount": mount, "free_kib": free * GB, "repos": [
                {"client": n + ".example", "kib": int(size * GB), "snapshots": k, "week_kib": 0} for n, size, k in kept]}
            h["offsite"] = {"place": place, "time": "05:30"}
            run = OFFSITE_RUNS.get(os.environ.get("KIWI_PREVIEW_OFFSITE", "")) if place else None
            if run:                 # how its last offsite copy ended (KIWI_PREVIEW_OFFSITE: clock, done, near, full)
                h["offsite"]["until"] = "07:00"
                w["facts"]["backup_store"]["offsite"] = {"last": 1, "age": 3600, "run": dict(run, at=1, networks=3)}
                w["problems"] = w["problems"] + [p for p in _facts().assess(w["facts"])[1] if p["key"].startswith("offsite")]
                w["state"] = max([w["state"]] + [p["level"] for p in w["problems"]], key=("ok", "warn", "bad").index)
        if (w["facts"].get("backup") or {}).get("last"):
            w["facts"]["backup"] = dict(w["facts"]["backup"], copies=[
                {"server": "backup.%s.example" % s, "age": w["facts"]["backup"]["age"]} for s in stores
                if h["name"] in [k[0] for k in stores[s][2]]])
    # kumquat stands at a friend's (another site); sorbet has a standby; a second network is linked. lychee has
    # reported from there for two days (the control node's `reported`, in `list`): its page offers Take friend
    for h in hosts:
        h["site"] = "friend" if h["name"] == "kumquat" else "home"
        if h["name"] in ("papaya", "quince"):       # (their disks are encrypted: New LUKS password…)
            h.update(luks_disk=True, luks_kept=True)
        if h["name"] == "lychee":
            h["reported"] = {"site": "friend", "since": int(time.time()) - 2 * 86400}
    hosts.append(dict(next(h for h in hosts if h["name"] == "sorbet"), name="sorbet-b", standby_of="sorbet", address="192.168.1.70"))
    said.append(dict(next(w for w in said if w["host"] == "sorbet"), host="sorbet-b", target="core@192.168.1.70"))
    master = next(w for w in said if w["host"] == "sorbet")
    master["facts"] = dict(master["facts"], opened={"kiwi2": ["git.damson", "cloud.damson", "crumble:22"]},
                           partner_masters={"kiwi2": "crumble.internal"})
    linked = [{"name": "kiwi2", "mesh": "10.10.0.0/16", "domain": "internal", "exit": False, "internet": False, "shared": 2,
               "reach": ["cloud.papaya", "git.medlar"]}]
    if WELL:            # (its pictures are for everybody: names nobody has)
        linked[0].update(name="orchard", domain="orchard.example")
        master["facts"].update(opened={"orchard": ["git.plum", "cloud.plum", "cherry:22"]}, partner_masters={"orchard": "cherry.orchard.example"})
    sources = [{"name": "kiwi-modules-personal", "url": "https://github.com/someone/kiwi-modules-personal",
                "commit": "d8464b8b8ffbe0ba9848fe1e2009c0e6f252204f", "tag": "v0.1.0", "modules": ["smartfritz"]}]
    # guava's local AI, Unsloth Studio (the Model row on its Services tab; backlog 41): the model it loads after a start.
    # KIWI_PREVIEW_AI=1: guava is on, and Studio lists its models (a model with two quants, one of them loaded)
    for h, w in zip(hosts, said):
        if h["name"] == "guava":
            h["ai"] = {"engine": "studio", "model": AI_MODELS[0][0] + ":" + AI_MODELS[0][1][0], "context": 262144, "key": True, "models": []}
            if os.environ.get("KIWI_PREVIEW_AI"):
                f = facts(0.6, 24, (64, 31.5), [("/var", 480, 212)], 3, up=2 * 3600)
                f = dict(f, encryption="bound", services=[{"name": "kn-" + m, "state": "active", "running": True, "status": "Up 2 hours",
                                                           "image": "", "health": "", "stack": True} for m in h["modules"]],
                         ai=ai_listing())
                w.update(ok=True, state="ok", notes=[], facts=f)
    # lychee keeps itself current and holds a restart for its maintenance window, as the control node says it in its last look
    if os.environ.get("KIWI_SHOTS_HELD"):
        next(w for w in said if w["host"] == "lychee")["engine"] = {
            "state": "held", "held": ["reverse-proxy"], "window": "Sunday from 03:30", "whole": True}
    # apps with a warm standby (KIWI_PREVIEW_STANDBY, partstandby.py): medlar does not answer, and kumquat has a replica of its git that
    # a person may start, and one of its onion that is older than the backup, and its paste was being switched over when it went;
    # quince's vault waits for a word after a reboot
    if os.environ.get("KIWI_PREVIEW_STANDBY"):
        now, by, on = int(time.time()), {h["name"]: h for h in hosts}, {w["host"]: w for w in said}
        for name, e in planned().items():       # each one's window as it keeps it, why, and where it meets another's
            if name in by:
                from kiwiserver import windows
                by[name].update(updates=e["updates"], updates_why=windows.why(e), updates_overlap=e["overlap"])
        by["medlar"].update(keep_ready=READY["medlar"],
                            standby={"asks": ["git", "onion"], "docker": False, "backup": now - 9 * 3600, "started": [
                                {"part": "paste", "to": "kumquat", "at": now - 700, "gone": False, "done": None, "tries": 1, "copied": None, "folders": []}]})
        for h in ("medlar", "kumquat"):
            by[h]["modules"] = by[h]["modules"] + [x for x in ("backup",) if x not in by[h]["modules"]]
        on["kumquat"]["facts"].setdefault("backup", {"last": now - 5 * 3600, "age": 5 * 3600})
        on["kumquat"]["facts"]["standby"] = [{"part": "git", "from": "medlar.example", "age": 480, "copied": now - 480, "error": "", "pause": 0},
                                             {"part": "onion", "from": "medlar.example", "age": 40000, "copied": now - 40000, "error": "", "pause": 0}]
        by["quince"].update(keep_ready=READY["quince"], standby={"asks": ["vault"], "docker": False, "backup": now - 3 * 86400, "started": []})
        on["quince"]["facts"]["gate"] = [{"part": "vault", "waits": True, "standby": "lychee", "containers": ["kn-vault"]}]
        on["quince"]["problems"].insert(0, _facts().problem(
            "bad", "vault waits: neither lychee, its warm standby, nor the control node has said that it still runs here", "standby-waits",
            who="vault", target="kn-vault"))
    if WELL:
        well(hosts, said)
    if os.environ.get("KIWI_PREVIEW_MANY"):
        many(hosts, said)
    masters = [{"name": "sorbet", "mesh": "10.9.0.0/16", "address": "10.9.0.1", "dns": "10.9.0.1", "wg_host": "sorbet.example"}]
    masters += [{"name": n, "mesh": "10.%d.0.0/16" % (100 + i), "address": "10.%d.0.1" % (100 + i), "dns": "10.%d.0.1" % (100 + i),
                 "wg_host": n + ".example"} for i, (n, _site) in enumerate(MASTERS)]
    if TWO:             # a second master in use: every machine has a place on both
        name, mesh, addr, asked = SECOND
        sorbet = next(h for h in hosts if h["name"] == "sorbet")
        sorbet["wg_host"] = "sorbet.example"
        for h in hosts:
            if h["role"] == "node" and h.get("vpn_ip"):
                h["places"] = [{"master": "sorbet", "address": h["vpn_ip"]}, {"master": name, "address": h["vpn_ip"]}]
        hosts.insert(1, dict(sorbet, name=name, hostname=name + ".example", vpn_ip=addr, address="192.168.1.71", wg_host=name + ".example",
                             sites=["%s.%s.example" % (s, name) for s in ("wg", "pihole")],
                             site_labels={"%s.%s.example" % (s, name): label(s) for s in ("wg", "pihole")}))
        said.insert(1, dict(next(w for w in said if w["host"] == "sorbet"), host=name, target="core@%s.example" % name))
        masters.append({"name": name, "mesh": mesh, "address": addr, "dns": asked, "wg_host": name + ".example"})
        if TWO == "failover":           # the first master does not answer: gelato carries the network
            first = next(w for w in said if w["host"] == "sorbet")
            first.update(ok=False, state="down", problems=[{"level": "bad", "text": "It does not answer.", "key": "unreachable"}],
                         facts={})
    if os.environ.get("KIWI_PREVIEW_CARDS"):    # Write card… (backlog 542): papaya's card reader with an old card, a USB stick, a backup disk
        for w in said:
            if w["host"] == "papaya" and w.get("facts"):
                w["facts"] = dict(w["facts"], cards=cards())
    if os.environ.get("KIWI_PREVIEW_BOARD"):    # a board added and its encrypted image built (backlog 539): Image ready
        image = os.environ["KIWI_PREVIEW_BOARD"]       # (the image file, made up: KIWI_PREVIEW_BOARD=PATH of loquat.img.xz)
        hosts.append({"name": "loquat", "hostname": "loquat.example", "role": "node", "modules": ["mesh", "reverse-proxy"],
                      "phase": "install", "sites": [], "site_labels": {}, "vpn_ip": "10.9.0.%d" % (len(hosts) + 1), "next": "",
                      "errors": [], "target": "armbian", "builder": "papaya", "provider": "", "address": "192.168.1.67/24",
                      "logins": [], "updates": dict(UPDATES), "at_boot": "automatic", "disk": None, "on_done": "",
                      "iso": image, "dir": os.path.dirname(image), "status": {"iso": True, "script": True}})
    exits = {"family": masters[0]["name"], "staff": masters[1]["name"]} if SEVERAL and masters[1:] else {}
    return ({"domain": "example", "mesh": "10.9.0.0/24", "master_ip": "10.9.0.1", "groups": dict(GROUPS), "exits": exits, "default_group": "family",
             "group_exits": exits, "member_of": dict(MEMBER_OF), "no_group": "10.9.239.0/24", "admin_groups": ["admins"], "admin_blocked": [],
             "groups_wait": {"annas-phone": {"machines": ["sorbet", "papaya"], "less": ["admins"]}} if SEVERAL else {},
             # (KIWI_SHOTS_PUBLIC=1: with the accounts for people from outside too)
             "accounts_at": dict({"accounts": "id.papaya.example"}, **({"accounts-public": "id.example.org"} if os.environ.get("KIWI_SHOTS_PUBLIC") else {})),
             "hosts": hosts, "module_sources": sources,
             # a newer kiwi-server release has steps for these two, and nothing else changed (the overview's quiet line)
             "changed": [], "newer_release": [] if WELL else ["kumquat", "lime"],
             "linked": linked, "masters": masters},
            {"hosts": said})


# what guava's Studio has (made up, after the owner's lemonaide): (model, its quants), the first quant of the first loaded
AI_MODELS = (("peculiar-ragdoll/Tiel-Coder-35B-A3B-GGUF-MTP", ["UD-Q4_K_S", "UD-Q2_K_XL"]), ("unsloth/Qwen3-8B-GGUF", ["UD-Q4_K_XL"]),
             ("ggml-org/gemma-3-4b-it-GGUF", ["Q4_K_M"]))


def ai_listing():
    """guava's Studio as its machine reports it (facts.ai_of over Studio's /v1/models): one model loaded."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
    from kiwiserver import facts as factsmod
    data = []
    for i, (mid, quants) in enumerate(AI_MODELS):
        on = i == 0
        data.append(dict({"id": mid, "quant": quants[0], "loaded": on}, **({"context_length": 262144} if on else {})))
        data += [{"id": "%s:%s" % (mid, q), "quant": q, "loaded": on and q == quants[0]} for q in quants] if len(quants) > 1 else []
    return factsmod.ai_of(json.dumps({"data": data}), "")


_SITES = []


def label(site):
    """What the page and Kiwi Server call a site: as kiwi-server names it (health.py, from the module's
    title in module.yaml), with this checkout's modules."""
    if not _SITES:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
        from kiwiserver import health, modules as modmod
        _SITES.append(health.sites_of(modmod.discover(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "modules"))))
    first = site.split(".", 1)[0]
    return (_SITES[0].get(first) or {}).get("label") or first.capitalize()


def health(now):
    """What the looks would have kept about this network (health.py): one service that does not
    answer on a machine that says it is fine, and an incident that is over."""
    listed, status = answers()
    down = {h["host"] for h in status["hosts"] if not h["ok"]}
    rows = []
    for h in listed["hosts"]:
        for site in h["sites"]:
            first = site.split(".", 1)[0]
            ok = h["name"] not in down and (bool(WELL) or site != "paperless.papaya.example")
            rows.append({"site": site, "label": label(site), "host": h["name"], "ok": ok,
                         "public": first in ("cloud", "id"),
                         "admin": first in ("control", "portainer", "pihole", "wg"), "since": now - (2400 if not ok else 400000)})
    # 90 days of looks, every ten minutes: most days fine, a few with a gap, one long outage
    days = {}
    for n, r in enumerate(rows):
        for i in range(90 if n % 3 else 40):          # some services are newer
            day = time.strftime("%Y-%m-%d", time.localtime(now - i * 86400))
            asked = 144 if i else 60
            missed = 0 if (i * 7 + n) % 23 else (2 if i % 2 else 30)
            if r["site"] == "cloud.papaya.example" and i == 2:
                missed = 17
            if not r["ok"] and i == 0:
                missed = 14
            days.setdefault(r["site"], {})[day] = [asked, asked - missed, (asked - missed) * (90 + n * 13), asked - missed]
    return {"checked": now - 180, "machines": {"on": len(status["hosts"]) - len(down), "of": len(status["hosts"])},
            "window": "Sun 03:30", "services": rows, "items": {}, "did": {}, "days": days,
            "onion": {"cloud.papaya.example": "c3l5ahmvbn2jdqhzw3sc6t3obkzexkojcxy7sqz6bzvwrn7ebtxwqqid.onion"},
            "join": "https://id.papaya.example/join",
            "incidents": [{"key": "service:cloud.papaya.example", "text": "Files (Nextcloud) does not answer (cloud.papaya.example)",
                           "from": now - 190000, "to": now - 187700},
                          {"key": "machine:medlar", "text": "medlar does not answer", "from": now - 5000, "to": now - 4000 if WELL else None},
                          {"key": "service:paperless.papaya.example", "text": "Documents (Paperless) does not answer (paperless.papaya.example)",
                           "from": now - 2400, "to": now - 1800 if WELL else None}]}


def recovery(status_file):
    """The made-up network's recovery report, `recovery --porcelain`'s own answer: its machines written as a fleet file
    (each with its backup server, papaya's offsite copy, two disks that Tang servers unlock), with what they said last."""
    import contextlib
    import io
    import tempfile
    import types
    from unittest import mock
    from kiwiserver import cli, fleetstate, luks, recovery as recoverymod
    to = {"sorbet": "lychee", "papaya": "lychee", "lychee": "papaya", "quince": "lychee", "kumquat": "papaya", "lime": "lychee"}
    lines = ["defaults:", "  domain: example", "hosts:"]
    standby = os.environ.get("KIWI_PREVIEW_STANDBY") or ""
    for name, role, modules, _sites, _state, _problems, _f in MACHINES:
        lines += ["  %s:" % name, "    role: %s" % role, "    target: ucore"]
        if name in ("papaya", "quince"):
            lines += ["    unlock: {rings: [lychee, lime]}"]
        lines += ["    %s:" % role, "      modules: [%s]" % ", ".join(modules)]
        if name in to:
            lines += ["      backup: {servers: ['https://backup.%s.example'], restore_test: %s}" % (to[name], "weekly" if name == "papaya" else "'off'")]
        if name == "papaya":
            lines += ["      backup-server: {offsite_url: 'https://dav.offsite.example/kiwi', offsite_user: kiwi}"]
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "fleet.yaml")
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        now = time.time()
        fleetstate.change(d, lambda st: st.update(applied={m[0]: now - 40 * 86400 for m in MACHINES}, copy={"hosts": {"lychee": now - 7 * 3600}}))
        out = io.StringIO()
        # its secret store: who opens it, and a recovery key nobody tried yet (no key is made: the report asks for no more)
        class Kept:
            for_fleet = classmethod(lambda cls, _path: cls())
            exists = lambda self: True          # noqa: E731
            ways = lambda self: [("control", "age1a"), ("desktop", "age1b"), ("office-laptop", "age1c"), ("recovery", "age1r")]  # noqa: E731
        with mock.patch.object(recoverymod, "storemod", types.SimpleNamespace(**dict(vars(recoverymod.storemod), Store=Kept))), \
                mock.patch.object(luks, "shown_key", lambda h: "on record"), contextlib.redirect_stdout(out):
            cli.main(["recovery", path, "--porcelain", "--status", status_file])
        return json.loads(out.getvalue())


def snapshots(host):
    """`backups HOST --porcelain`: a week of nights of the machine's apps, on its backup server."""
    apps = {"papaya": ("cloud", "vault", "immich", "paperless"), "quince": ("vault",)}.get(host, ("vpn-server",))
    night = time.time() - 5 * 3600
    return {"servers": [{"server": "backup.lychee.example", "ok": True, "snapshots": [
        {"module": m, "time": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(night - n * 86400 + i * 60))}
        for i, m in enumerate(apps) for n in range(7)]}]}


VIDEO = 182000000       # bytes of VID_2069.mp4 in the made-up backup


def in_backup(path, app="cloud", night=0, **more):
    """The question for a folder ("anna/files/Photos") of one of open_backup's backups."""
    import hashlib
    return json.dumps(dict({"app": app, "source": "lychee", "id": hashlib.sha256(("%s %d" % (app, night)).encode()).hexdigest(), "root": 0,
                            "path": path.split("/")}, **more))


def open_backup(host, asked):
    """`backups HOST --open`: 31 nights of the machine's apps, and in Nextcloud's the files of two people. The answers are
    openbackup.py's own; what restic would say is made up here."""
    import hashlib
    import types
    from kiwiserver import openbackup
    import contextlib
    import tarfile
    data, night = "/source/home/user/docker/knnc-data", 1782443640          # (26 Jun 2026, 03:14 UTC: pictures that stay the same)
    stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))      # noqa: E731
    sizes = {"cloud": 61e9, "immich": 96e9, "paperless": 4.1e9, "vault": 12e6, "git": 1.8e9}
    rows = [{"id": hashlib.sha256(("%s %d" % (m, n)).encode()).hexdigest(), "time": stamp(night - n * 86400 + i * 60), "at": night - n * 86400 + i * 60, "app": m,
             "kind": "bulk", "paths": [data, "/source/mnt/data/family"] if m == "cloud" else ["/source/x"], "size": int(size)}
            for i, (m, size) in enumerate(sizes.items()) for n in range(31)]
    photos = [("IMG_%04d.jpg" % (2071 - i), "file", 3700000 + i * 7919 % 1400000, night - 30000 - i * 21600 - i * i * 420) for i in range(460)]
    photos[2], photos[8] = ("VID_2069.mp4", "file", VIDEO, photos[2][3]), ("Packing list.pdf", "file", 88000, photos[8][3])
    there = {data: [("anna", "dir", None, night), ("ben", "dir", None, night), ("appdata_x", "dir", None, night)],
             data + "/anna/files": [("Documents", "dir", None, night - 9e5), ("Photos", "dir", None, night - 3e4), ("Notes.md", "file", 3100, night - 2e6)],
             data + "/anna/files/Photos/Scans": [("scan.pdf", "file", 640000, night - 4e6)],
             data + "/anna/files/Photos": [("Holiday Norway", "dir", None, night - 27e6), ("Scans", "dir", None, night - 4e6)] + photos}

    class Source:
        def backups(self):
            return sorted(rows, key=lambda r: -r["at"])

        def folder(self, ident, top):
            if top not in there:
                raise openbackup.Refused(404, "This folder is not in this backup.")
            for name, kind, size, at in there[top]:
                yield {"name": name, "type": kind, "size": size, "mtime": stamp(at)}
        def tree(self, ident, paths):
            """As Source.tree: {path: [(steps, entry)]}."""
            def below(path, steps):
                for e in self.folder(ident, path) if path in there else ():
                    yield steps + (e["name"],), e
                    if e["type"] == "dir":
                        yield from below(path + "/" + e["name"], steps + (e["name"],))
            out = {}
            for p in paths:
                up, _s, name = p.rpartition("/")
                own = next((e for e in self.folder(ident, up) if e["name"] == name), None) if up in there else {
                    "name": name, "type": "dir", "size": None, "mtime": stamp(night)} if p in there else None
                if own is None:
                    raise openbackup.Refused(404, "What was chosen is not in this backup.")
                out[p] = [((), own)] + list(below(p, ()))
            return out

        @contextlib.contextmanager
        def pieces(self, mode, ident, paths):
            """The script's `data`: zeros of the right number."""
            def body():
                for p in paths.split("\0")[:-1]:
                    if p[0] == "f":
                        yield from zeros(self.tree(ident, [p[1:]])[p[1:]][0][1]["size"])
                    else:
                        for steps, e in self.tree(ident, [p[1:]])[p[1:]][1:]:
                            m = tarfile.TarInfo("/".join(steps))
                            m.type, m.size = tarfile.DIRTYPE if e["type"] == "dir" else tarfile.REGTYPE, e["size"] or 0
                            yield m.tobuf(tarfile.PAX_FORMAT)
                            yield from zeros(m.size + -m.size % 512)
                        yield bytes(1024)
                    yield openbackup.END
            yield body()

    def zeros(n):
        while n:
            yield bytes(min(n, 65536))
            n -= min(n, 65536)
    source = Source()
    source.server = types.SimpleNamespace(name="lychee")
    machine = types.SimpleNamespace(name=host, hostname=host + ".example", module_settings={"cloud": {"shared_folders": {"Family": "/mnt/data/family"}}},
                                    role_settings_raw={}, role_settings={})
    q = openbackup.question(json.dumps(asked).encode())
    try:
        if os.environ.get("KIWI_PREVIEW_NO_FILES"):
            raise openbackup.Refused(409, "Stopped: the backups on lychee are being pruned. Try again later.")
        if q["what"] == "download":
            return openbackup.download(machine, [(source, source.backups())], q)
        return {"answer": (openbackup.answer_open if q["what"] == "open" else openbackup.answer_ls)(machine, [(source, source.backups())], [], q)}
    except openbackup.Refused as e:
        return {"error": str(e), "status": e.status}


def send_backup(host, asked, out, breaks=False):
    """What `backups HOST --open` writes: a line of JSON, and after a download's its bytes (`breaks`: only the first of them)."""
    said, pieces = open_backup(host, asked), ()
    if isinstance(said, tuple):
        said, pieces = {"answer": said[0]}, said[1]
    out.write(json.dumps(said) + "\n")
    out.flush()
    for n, piece in enumerate(pieces):
        if breaks and n == 3:
            sys.stdout.flush()
            os._exit(11 if breaks == "pruned" else 1)
        out.buffer.write(piece)
    out.buffer.flush()


def fleet_yaml():
    lines = ["defaults:", "  domain: example", "hosts:"]
    standby = os.environ.get("KIWI_PREVIEW_STANDBY") or ""
    for name, role, modules, _sites, _state, _problems, _f in MACHINES:
        lines += ["  %s:" % name, "    role: %s" % role, "    target: ucore", "    %s: {modules: [%s]}" % (role, ", ".join(modules))]
        if name == "sorbet":                    # its standby: the same master on a second machine
            lines += ["    standby:", "      sorbet-b: {address: 192.168.1.70}"]
        if name == "sorbet" and TWO:            # a second master in use, with a range of its own
            lines += ["  %s:" % SECOND[0], "    role: master", "    target: ucore",
                      "    master: {mesh_subnet: %s, modules: [%s]}" % (SECOND[1], ", ".join(modules))]
        if name == "kumquat":                   # at a friend's
            lines += ["    network: {dhcp: true, site: friend}"]
        if name == "guava":                     # a workstation's AI: on only when someone wants it
            lines += ["    on_demand: true"]
        if standby and name in READY:           # apps with a warm standby (KIWI_PREVIEW_STANDBY)
            lines += ["    keep_ready: {%s}" % ", ".join("%s: %s" % kv for kv in sorted(READY[name].items()))]
        if standby == "overlap" and name == "quince":   # a time of its own, where lychee and the control node restart too
            lines += ["    updates: {time: \"04:00\"}"]
    if os.environ.get("KIWI_PREVIEW_MANY"):     # the large network: the same machines many() answers for
        more = []
        many(more, [])
        for h in [h for h in more if h["role"] == "master"]:
            lines += ["  %s:" % h["name"], "    role: master", "    target: ucore",
                      "    master: {mesh_subnet: %s, modules: [%s]}" % (h["vpn_ip"][:-3] + "0.0/16", ", ".join(h["modules"]))]
        for h in [h for h in more if h["role"] == "node"]:
            lines += ["  %s:" % h["name"], "    role: node", "    target: ucore", "    node: {modules: [%s]}" % ", ".join(h["modules"]),
                      "    network: {dhcp: true, site: %s}" % json.dumps(h["site"])]
    if os.environ.get("KIWI_PREVIEW_BOARD"):    # the board of answers(): its encrypted image built on papaya
        lines += ["  loquat:", "    role: node", "    target: armbian", "    node: {modules: [mesh, reverse-proxy]}",
                  "    armbian: {board: orangepi4-lts, encrypt: true, builder: papaya}", "    unlock: {ssh: true}",
                  "    network: {dhcp: false, address: 192.168.1.67/24, gateway: 192.168.1.1}"]
    # people's computers (clients() says how they are)
    lines += ["clients:"] + ["  %s: %s" % (n, json.dumps(b)) for n, b in laptop_blocks().items()] if LAPTOPS else [
        "clients:", "  annas-laptop: {}", "  pentest-stick: {}", "  office-pc: {kind: managed}"]
    return "\n".join(lines) + "\n"


def lsblk_cards(here=False):
    """lsblk's JSON (-J -b -O, cut to what card.py reads) of made-up removable drives: an SD card in a USB card reader with
    an old card's partitions, a USB stick, and a USB disk with a backup on it, mounted. `here`: the ones of the computer
    beside Kiwi Server instead (an SD card in its own reader, nothing else)."""
    def disk(name, size, vendor, model, serial, ident, rm, children):
        return {"name": name, "path": "/dev/" + name, "type": "disk", "tran": "usb", "rm": rm, "hotplug": True, "ro": False, "size": size,
                "vendor": vendor, "model": model, "serial": serial, "fstype": None, "label": None, "uuid": None, "mountpoints": [None],
                "id-link": ident, "children": children}

    def part(name, size, fstype, label, uuid, mounts=()):
        return {"name": name, "path": "/dev/" + name, "type": "part", "tran": "usb", "rm": False, "hotplug": True, "ro": False,
                "size": size, "fstype": fstype, "label": label, "uuid": uuid, "mountpoints": list(mounts) or [None]}
    if here:
        return {"blockdevices": [disk("sdb", 31914983424, "Generic", "SD/MMC", "000000000201", "usb-Generic_SD_MMC_000000000201-0:0", True,
                                      [part("sdb1", 31913934848, "vfat", "PHOTOS", "1A2B-3C4D", ["/run/media/anna/PHOTOS"])])]}
    return {"blockdevices": [
        disk("sda", 31914983424, "Generic", "SD/MMC", "000000000101", "usb-Generic_SD_MMC_000000000101-0:0", True,
             [part("sda1", 268435456, "ext4", "armbi_boot", "6f0c1e2a-0000-4000-8000-000000000001"),
              part("sda2", 3221225472, "crypto_LUKS", None, "6f0c1e2a-0000-4000-8000-000000000002")]),
        disk("sdb", 16008609792, "Made Up", "Stick", "0000000000000102", "usb-Made_Up_Stick_0000000000000102-0:0", True,
             [part("sdb1", 16007561216, "exfat", "STICK", "64E2-0102")]),
        disk("sdc", 500107862016, "Made Up", "SSD", "0000000000000103", "usb-Made_Up_SSD_0000000000000103-0:0", False,
             [part("sdc1", 500106813440, "ext4", "backup", "6f0c1e2a-0000-4000-8000-000000000003", ["/mnt/backup"])])]}


def cards(here=False):
    """lsblk_cards() as a machine's report has them (card.drives)."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
    from kiwiserver import card
    return card.drives(json.dumps(lsblk_cards(here)))


def hidden():
    """Two hidden services, as `onion --porcelain` lists them: one for anyone, one for a named person."""
    return {"services": [
        {"host": "papaya", "service": "vault", "site": "vault.papaya.example", "address": "kiwi" + "a2" * 26 + ".onion", "clients": []},
        {"host": "medlar", "service": "git", "site": "git.medlar.example", "address": "kiwi" + "b3" * 26 + ".onion", "clients": ["anna"]}]}


def history(host):
    """What a machine remembers (`history --porcelain`): a few days with an apply, updates, backups
    (one refused, with its reason) and a start, in this computer's time."""
    now = time.time()

    def at(hours):
        return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now - hours * 3600))
    return {"host": host, "entries": [
        {"time": at(0.4), "what": "a backup ran", "kind": "backup"},
        {"time": at(0.5), "what": "a backup failed", "kind": "failed",
         "detail": "create repository at rest:https://backup.lychee.example/%s.example/ failed: unexpected HTTP response (401)" % host},
        {"time": at(5), "what": "applied: kiwi-server 2.306.3, from desk", "kind": "apply"},
        {"time": at(5.2), "what": "started", "kind": "boot"},
        {"time": at(26), "what": "the nightly update ran", "kind": "update"},
        {"time": at(27), "what": "a backup ran", "kind": "backup"},
        {"time": at(50), "what": "the nightly update ran", "kind": "update"},
        {"time": at(51), "what": "a backup ran", "kind": "backup"}]}


def activity():
    """The control node's tasks and log (`control activity --porcelain`): an apply done from the page
    (the same apply the machine remembers), a move running now, a restart."""
    now = time.time()

    def at(hours):
        return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now - hours * 3600))
    return {"jobs": [{"id": "j3", "action": "move", "hosts": ["papaya", "lychee"], "state": "running", "started": at(0.05), "user": "anna"},
                     {"id": "j2", "action": "apply", "hosts": ["papaya"], "state": "ok", "started": at(5.01), "user": "anna"}],
            "entries": [{"time": at(0.05), "user": "anna", "what": "move", "hosts": ["papaya", "lychee"], "part": "files"},
                        {"time": at(5.01), "user": "anna", "what": "apply", "hosts": ["papaya"], "result": "ok"},
                        {"time": at(30), "user": "bert", "address": "10.8.0.7", "what": "reboot", "hosts": ["lychee"], "result": "ok"}]}


def clients():
    """What `kiwi-server client list --porcelain` would say: the people's computers of fleet_yaml()
    as the control node knows them: one on, one a system on a stick that runs on another's hardware, one
    that has not joined."""
    now = time.time()
    if LAPTOPS:
        return {"clients": list(laptop_rows().values())}
    return {"clients": [
        {"name": "annas-laptop", "state": "on", "seen": now - 40,
         "facts": dict({"hostname": "annas-laptop", "os": "Bluefin 43", "vpn": [{"link": "kiwi-home"}], "crypt": 1, "clevis": True, "place": HOME,
                        "updates": "none-staged", "agent": "3", "box": "made-up", "profile": "1f3a9c2"},
                       **({"vpn": [{"link": "kiwi-home"}, {"link": "kiwi-home-b"}], "exit": "b" if TWO == "failover" else "a",
                           "exit_via": SECOND[3] if TWO == "failover" else "10.9.0.1", "agent": "48"}
                          if TWO else {}))},
        {"name": "pentest-stick", "state": "away", "seen": now - 3 * 86400, "box_of": "annas-laptop",
         "facts": {"hostname": "pentest", "os": "Fedora Silverblue 45", "vpn": [], "crypt": 1, "updates": "4", "agent": "3", "place": FRIEND}},
        {"name": "office-pc", "state": "never", "facts": {}, "kind": "managed"}]}


def partners():
    """federation.yaml of the made-up network: kiwi2 linked, reaching papaya's files, its family's devices leaving through
    it (as Linked networks shows a linked network on both sides)."""
    return {"kiwi2": {"share": ["cloud.papaya"], "mesh": "10.10.0.0/16", "domain": "internal", "endpoint": "203.0.113.7:51821",
                      "from": ["10.10.3.0/24"], "exit": ["family"]}}


def access(listed):
    """What `kiwi-server access FLEET --porcelain` would say: three groups of the VPN with the made-up
    devices in them, and the linked network. The rows are made by the real access.view() from
    made-up facts, so they keep the shape the app and the page read."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
    from kiwiserver import access as accessmod
    admin = ("wg", "pihole", "portainer", "control")
    found = [{"name": h["name"], "hostname": h["hostname"], "ip": h["vpn_ip"], "master": h["role"] == "master",
              "services": sorted(s.split(".")[0] for s in h["sites"]),
              "admin": sorted(s.split(".")[0] for s in h["sites"] if s.split(".")[0] in admin), "tor": []}
             for h in listed["hosts"] if not h.get("standby_of")]
    ranges = dict(GROUPS)
    groups = {"family": {"subnet": ranges["family"], "reach": ["apps"]},
              "guests": {"subnet": ranges["guests"], "reach": ["cloud.papaya", "photos.papaya"], "peers": False},
              "staff": {"subnet": ranges["staff"], "reach": ["all"]},
              "admins": {"subnet": ranges["admins"], "reach": ["all"], "admin": True}}
    if SEVERAL:
        groups["contractors"] = {"subnet": ranges["contractors"], "reach": ["cloud.papaya"], "peers": False, "internet": False, "block": ["photos.papaya", "internet"]}
    partners = {x["name"]: {"share": list(x["reach"]), "mesh": x["mesh"]} for x in listed.get("linked") or []}
    addresses = {}
    for name, text in devices():
        addresses[name] = next(line.split("=")[1].strip().split("/")[0] for line in text.splitlines() if line.startswith("Address"))
    master = next(m["name"] for m in found if m["master"])
    return {"master": master, "masters": [m["name"] for m in found if m["master"]],
            "who": accessmod.view(groups, partners, found, listed["domain"], addresses, MEMBER_OF), "machines": found, "no_group": "10.9.239.0/24",
            "devices": {n: dict(zip(("groups", "reaches"), accessmod.its_groups(groups, MEMBER_OF, n, a, "10.9.239.0/24")), address=a)
                        for n, a in addresses.items()}}


def staff():
    """The rest of the 2000 of a large network: (name, display name, Jabber, role), sixty of them admins or operators."""
    first = "Ada Ben Cleo Dan Eva Finn Gina Hugo Ines Jan Kira Leo Mia Nils Olga Paul Rita Sam Tara Uwe Vera Will Yara Zoe Ali".split()
    last = "Adler Brandt Conrad Dorn Engel Falk Graf Hahn Iven Jung Kern Lang Moor Nagel Ott Pohl Quast Roth Sommer Thiel".split()
    return [("%s.%s%s" % (f.lower(), n.lower(), k or ""), "%s %s" % (f, n), i % 3 == 0, "admins" if i < 12 else "operators" if i < 60 else "")
            for i, (k, n, f) in enumerate((k, n, f) for k in range(4) for n in last for f in first) if i < 1997]


def accounts(*argv, user="admin"):
    """What `kiwi-server accounts` would say about a made-up sign-up: three people, two waiting, codes."""
    now = time.time()
    what = argv[0] if argv else ""
    if "--jabber" in argv and what == "requests":
        return [{"hint": "1c2d", "name": "gustav", "why": "Gustav from the band, to chat on Jabber", "at": now - 600, "state": "waiting"}]
    if "--jabber" in argv and what == "invites":
        return [{"hint": "77aa", "uses": 5, "used": 2, "until": now + 5 * 86400, "note": "the band", "live": True}]
    if "--public" in argv and what == "requests":
        return [{"hint": "5e6f", "name": "hanna", "why": "Hanna, a customer: to get at the plans you share", "at": now - 1800, "state": "waiting"}]
    if "--public" in argv and what == "invites":
        return [{"hint": "88bb", "uses": 10, "used": 4, "until": now + 6 * 86400, "note": "customers", "live": True}]
    if "--public" in argv and what == "list":
        return [{"name": [n], "displayname": [d], "memberof": []} for n, d in (("ida", "Ida Example"), ("jonas", "Jonas"))]
    if what == "list":
        return [{"name": [n], "uuid": ["%08d-1111-4111-8111-111111111111" % (i + 1)], "displayname": [d], "memberof": (["jabber@id.papaya.example"] if j else []) + ([r + "@id.papaya.example"] if r else [])}
                for i, (n, d, j, r) in enumerate((("anna", "Anna Berg", True, "admins"), ("bert", "Bert", False, "operators"),
                                   ("carla", "Carla from the club", False, ""), *(staff() if LARGE else ())))]
    if what == "invites":
        return [{"hint": "9c21", "uses": 3, "used": 1, "until": now + 9 * 86400, "note": "the climbing club", "live": True},
                {"hint": "b0d4", "uses": 1, "used": 1, "until": now + 2 * 86400, "note": "Dora", "live": False}]
    if what == "requests":
        return [{"hint": "4db9", "name": "emil", "why": "Emil, Anna's brother: for the shared photos", "at": now - 5400, "state": "waiting"},
                {"hint": "7a7f", "name": "fritz", "why": "I would like a Jabber account to talk to my neighbours", "at": now - 86400, "state": "waiting"}]
    if what == "invite":
        return {"code": "kiwi-6350-7b83-4a21"}
    if what in ("create", "link"):
        return {"name": argv[1], "link": "https://id.papaya.example/ui/reset?token=made-up-token"}
    if what == "where":                     # Erase everywhere: what the apps keep of a person, and how long papaya's backups do
        name = argv[1] if len(argv) > 1 else "carla"
        return {"name": name, "backups": {"days": 56, "text": "up to 8 weeks", "at": "papaya"}, "parts": [
            {"part": "cloud", "label": "Nextcloud", "machine": "papaya", "key": "cloud@papaya", "found": True, "what": "212 files, 1 calendar", "tick": True},
            {"part": "immich", "label": "Immich", "machine": "papaya", "key": "immich@papaya", "found": True, "what": "86 photos", "tick": True},
            {"part": "git", "label": "Forgejo", "machine": "medlar", "key": "git@medlar", "found": False, "what": ""},
            {"part": "accounts", "label": "Accounts (Kanidm)", "machine": "papaya", "key": "accounts@papaya", "found": True, "what": "the account"}]}
    if what == "handover":                  # Offboard, Who takes over?: what the apps have of a person, and who has a user there
        alone, who = bool(os.environ.get("KIWI_PREVIEW_ALONE")), argv[1] if len(argv) > 1 else "carla"
        people = [[n, n] for n in ("anna", "bert", "carla") if n != who]
        return {"name": who, "apps": [
            {"key": "%s@%s" % (a, m), "machine": m, "app": a, "title": t, "user": who if alone else "made-up-id", "has": has, "own": "", "error": "",
             "people": people if a != "immich" else []} for a, m, t, has in (
                 ("cloud", "papaya", "Files (Nextcloud)", "212 files, 1 calendar"), ("git", "medlar", "Git (Forgejo)", "3 repositories"),
                 ("paperless", "papaya", "Documents (Paperless)", "38 documents"), ("immich", "papaya", "Photos (Immich)", "86 photos"))]}
    if what == "users":                     # Enable single sign-on for an app that people use already
        app, machine = argv[1].split("@")
        return {"key": argv[1], "title": {"cloud": "Files (Nextcloud)", "git": "Git (Forgejo)", "immich": "Photos (Immich)"}.get(app, "Documents (Paperless)"),
                "connected": bool(os.environ.get("KIWI_PREVIEW_SSO")), "admin": "admin", "accounts": ["anna", "bert", "carla"],
                "users": [{"user": u, "name": u.title(), "has": has, "how": {"git": "asks", "immich": "email"}.get(app, "join"), "noted": "",
                           "account": u if u in ("anna", "bert") else ""} for u, has in {
                    "git": (("anna", "3 repositories"), ("bert", "1 repository"), ("office", "")), "cloud": (("anna", "212 files, 1 calendar"), ("bert", "64 files")),
                    "immich": (("anna@home.example", "86 photos"),)}.get(app, (("anna", "212 documents"), ("bert", "38 documents"), ("office", "1904 documents")))]}
    if what == "import":                    # the CSV as the real one reads it; anna, bert and carla are there already
        from kiwiserver import cli
        with open(argv[1], encoding="utf-8-sig") as f:
            people = cli.import_rows(f.read())
        return {"people": [dict(p, exists=True) if p["name"] in ("anna", "bert", "carla") else
                           dict(p, link="https://id.papaya.example/ui/reset?token=made-up-%s" % p["name"]) for p in people]}
    return {"state": "done"}


# Rotate keys (Control.rotation, `rotate NETWORK --porcelain`): nothing under way, or a bit of everything: lime and quince
# still on the old SSH keys, fig on lime-tang's old keys, a CA rotation waiting for deb2's held restart, crumble's new
# WireGuard key announced (it switches in its maintenance window), sorbet's switched
def rotation(busy=False):
    if not busy:
        return {"pending": [], "last": "2026-11-20T10:00:00", "seed_pending": [], "seed_last": None,
                "rings": [{"name": "lime-tang", "pending": [], "under_way": False, "last": None}],
                "ca": {"under_way": False, "begun": None, "kind": "rsa4096", "last": None},
                "wireguard": [{"name": "papaya", "begun": None, "switched": None, "last": None, "devices": []}]}
    return {"pending": ["lime", "quince"], "last": None, "seed_pending": [], "seed_last": None,
            "rings": [{"name": "lime-tang", "pending": ["fig"], "under_way": True, "last": None}],
            "ca": {"under_way": True, "begun": "2026-12-09T03:39:00", "kind": "ecdsa-p384", "last": None,
                   "waits": [{"name": "quince", "why": "accounts restarts in its maintenance window, Sunday from 03:30"}]},
            "wireguard": [{"name": "papaya", "begun": "2026-12-09T02:39:00", "switched": None, "last": None,
                           "switches_words": "2026-12-13 03:30", "window": True, "devices": ["annas-pixel"]}]}


ROTATION_UNDER_WAY = ["CA certificate", "WireGuard key of papaya"]


# Reinstall over the network (GET /api/machines/NAME/netboot, `netboot NETWORK NAME --porcelain`): papaya runs the
# netboot app at home; lime waits for its reinstall there, medlar's was lost, kumquat (at a friend's) has no netboot node
def netboot(name, now=None):
    now = now or time.time()
    mac = "52:54:00:%s" % ":".join(("%06x" % (sum(map(ord, name)) * 2654435 % 0xffffff))[i:i + 2] for i in (0, 2, 4))
    row = {"state": "none", "until": None, "node": "papaya", "mac": mac, "why": None, "at": None, "job": None,
           "can": True, "cant_why": None, "cant_line": None}
    if name == "lime":
        row.update(state="held", until=int(now) + 5 * 3600 + 1200, at=int(now) - 600)
    elif name == "medlar":
        row.update(state="failed", at=int(now) - 3000, why="the control node restarted before papaya fetched its installer")
    elif name == "kumquat":
        row.update(node=None, mac=None, can=False,
                   cant_why="kumquat: no machine at its site (friend) runs the netboot app: add netboot to a node there",
                   cant_line="No machine at its site runs the netboot app")
    elif name in ("papaya", "sorbet", "guava"):
        reason = {"papaya": "papaya runs this control node: reinstalling it would wipe the network data it keeps while the "
                            "job runs on it",
                  "sorbet": "sorbet: no machine at its site (hoster) runs the netboot app: add netboot to a node there",
                  "guava": "guava: its MAC address is not known: set it in its settings (network.mac, aa:bb:cc:dd:ee:ff), "
                           "or apply it once: an apply learns it"}[name]
        row.update(node=None if name != "guava" else "papaya", mac=None, can=False, cant_why=reason, cant_line={
            "papaya": "It runs the control node", "sorbet": "No machine at its site runs the netboot app",
            "guava": "Set its MAC address in its settings first"}[name])
    return row


if __name__ == "__main__":          # as a stand-in for kiwi-server: madeup.py list|status|secrets|onion ...
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    listed, status = answers()
    if what == "onion" and "--show" in sys.argv:        # a person's key, made up: what Tor Browser asks for
        print("MADEUPKEYFORPREVIEWONLY" + "A" * 29)
        sys.exit(0)
    if what == "unlock" and "--porcelain" in sys.argv:    # NBDE: which Tang servers unlock which machine's disk
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
        from kiwiserver import unlock as _unlock
        rows = nbde()
        print(json.dumps({"machines": rows, "summary": list(_unlock.summary(rows)), "pcs": unlock_pcs()}))
        sys.exit(0)
    if what == "power" and "--porcelain" in sys.argv:       # the question before Reboot and Power off, in power.words' sentences
        from kiwiserver import power as _power
        name, act = sys.argv[3], "off" if "off" in sys.argv else "restart"
        way = next((r["way"] for r in nbde() if r["name"] == name), "")
        print(json.dumps({"host": name, "action": act, "what": _power.words(act, opens=way, self_unlock="--self-unlock" in sys.argv)}))
        sys.exit(0)
    if what == "unlock":                # Unlock disk: nothing real is asked
        print("error: the made-up network: nothing is unlocked", file=sys.stderr)
        sys.exit(1)
    if what == "history":
        print(json.dumps(history(sys.argv[3] if len(sys.argv) > 3 else "papaya")))
        sys.exit(0)
    if what == "control" and sys.argv[2:3] == ["add"]:     # control add FLEET phone NAME --manage [--group G] --porcelain
        rest = [x for x in sys.argv[4:] if not x.startswith("--")]
        group = sys.argv[sys.argv.index("--group") + 1] if "--group" in sys.argv else ""
        print(json.dumps(phone_code(rest[1] if len(rest) > 1 else "phone", group)))
        sys.exit(0)
    if what == "control" and sys.argv[2:3] == ["device"]:      # control device FLEET NAME [--traffic …] [--tunnel-choice on|off]
        print("%s: changed" % (sys.argv[4] if len(sys.argv) > 4 else "phone"))
        sys.exit(0)
    if what == "control" and sys.argv[2:3] == ["invites"]:     # control invites FLEET [--withdraw ID] --porcelain
        out = open_invites()
        if "--withdraw" in sys.argv:
            out = [i for i in out if i["id"] != sys.argv[sys.argv.index("--withdraw") + 1]]
        print(json.dumps({"invites": out}))
        sys.exit(0)
    if what == "control" and sys.argv[2:3] == ["me"]:       # control me FLEET --porcelain
        mira = os.environ.get("KIWI_PREVIEW_ME") == "mira"
        closed = mira and os.environ.get("KIWI_PREVIEW_STORE") == "closed"
        print(json.dumps({"kind": "accounts" if mira else "password", "person": "mira" if mira else "", "role": "admin" if mira else "",
                          "node": "closed" if closed else "open", "opens": closed, "locks": True}))
        sys.exit(0)
    if what == "control" and sys.argv[2:3] == ["controllers"]:     # control controllers FLEET [--remove NAME] --porcelain
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
        from kiwiserver.areas import NOT_REMOVED, controller_words
        kinds = CONTROLLER_KINDS
        names = list(CONTROLLERS)
        if "--remove" in sys.argv:
            names.remove(sys.argv[sys.argv.index("--remove") + 1])
        print(json.dumps({"controllers": [{"name": n, "words": controller_words(n, kinds.get(n)), "kind": kinds.get(n, ""), "me": n == "desktop",
                                           "removable": n not in NOT_REMOVED and n != "desktop"} for n in names]}))
        sys.exit(0)
    if what == "control" and sys.argv[2:3] == ["invite"]:  # control invite FLEET --porcelain
        print(json.dumps(invite()))
        sys.exit(0)
    if what == "control" and "activity" in sys.argv:
        print(json.dumps(activity()))
    if what == "control" and "orders" in sys.argv:      # `control orders FLEET NAME`: what a desktop was told
        now = time.time()
        for ago, w, state, said in ((26, "update", "ok", "started"), (3, "profile", "ok", "")):
            print("%s  %-9s %-8s %-7s %-14s %s" % (time.strftime("%d %b %H:%M", time.localtime(now - ago * 3600)), sys.argv[-1],
                                                   state, w, "-", said))
        sys.exit(0)
    if what == "netboot" and "--porcelain" in sys.argv:     # netboot FLEET NAME --porcelain: its reinstall, made up
        print(json.dumps(netboot([x for x in sys.argv[2:] if not x.startswith("--")][1])))
        sys.exit(0)
    if what == "accounts":              # accounts FLEET list|requests|invites|… : the made-up sign-up below
        print(json.dumps(accounts(*sys.argv[3:])))
        sys.exit(0)
    if what == "client":                # client list|invite|add|remove FLEET [NAME]: nothing real is asked or changed
        action = sys.argv[2] if len(sys.argv) > 2 else ""
        if action == "list":
            print(json.dumps(clients()))
        elif action == "invite":
            print("control.papaya.example/MADE0-UP000-C0DE0-00000-00000" if "--code" in sys.argv else
                  "https://control.papaya.example/api/client/join/made-up-code-0000" if "--link" in sys.argv else
                  "sh -c \"$(echo bWFkZS11cA== | base64 -d)\" kiwi https://control.papaya.example/api/client/join/made-up-code-0000")
        else:
            print("error: the made-up network: nothing is changed", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)
    if what == "access":                # access FLEET --porcelain: the rules; anything else would change them
        if "--porcelain" in sys.argv:
            print(json.dumps(access(listed)))
        else:
            print("the made-up network: nothing is changed", file=sys.stderr)
        sys.exit(0)
    print(json.dumps(listed if what == "list" else status if what == "status" else hidden() if what == "onion" else
                     {"store": True, "open": True} if what == "secrets" else {}))


def compliance():
    """Compliance at a glance for the made-up network (conformity.checks on made-up facts): a store with hybrid keys,
    backups everywhere but one at the same site, a copy at the other site nobody has seen yet, logs kept a week, the BSI profile on one proxy of two."""
    import types
    from kiwiserver import conformity
    machines = [{"name": n, "disk": "accepted" if n == "lime" else "encrypted", "public": n in ("sorbet", "papaya"),
                 "updates": {"enabled": True}} for n, *_ in MACHINES]
    data = [{"machine": "papaya", "parts": ["cloud"], "backed": True, "servers": ["lychee"], "together": False},
            {"machine": "quince", "parts": ["vault"], "backed": True, "servers": ["quince"], "together": True}]
    facts = {"machines": machines, "netcopy": {"store": True}, "backups": data, "groups": [{"name": "family"}],
             "admin_from_mesh": False, "accounts": {"second_factor": False}, "processors": [{}, {}, {}],
             "tax": [{"part": "cloud", "machine": "papaya"}]}
    sets = {"papaya": {"backup": {"restore_test": "weekly"}, "reverse-proxy": {"tls_profile": "bsi"}, "cloud": {"company": True}},
            "quince": {"backup": {"restore_test": "off"}}, "sorbet": {"reverse-proxy": {"tls_profile": "standard"}}}
    hosts = {n: types.SimpleNamespace(module_settings=s, role="master" if n == "sorbet" else "node", cfg={},
                                      target="coreos" if n == "quince" else "debian") for n, s in sets.items()}
    fleet = types.SimpleNamespace(defaults={"privacy": {"logs_days": 7, "dns_days": 7, "audit_days": 365}})
    # the last look: every machine answered, both backups of last night are there, papaya's copy at the other site not yet
    proof = {"said": {n: {"ok": True, "facts": {}} for n, *_ in MACHINES}, "data": {"papaya": True, "quince": True},
             "copies": {"papaya": None, "quince": False}, "tests": {"papaya": True}}
    found = conformity.checks(facts, hosts, fleet, pq=True, proof=proof)
    return {"checks": found, "score": conformity.score(found)}
