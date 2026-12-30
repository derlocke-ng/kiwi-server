"""`kiwi-server logins`: what a person types to get into a machine's services.

A module says in its module.yaml what there is to sign in to (`logins:`, kiwimodules.schema.Login):
a label, the site, the user name and the setting that holds the password. Here a machine's
own values go in: the address, the user name, and the password as the fleet has it, written
in the fleet file or generated from the seed. Nothing is asked of the machine, so a password
that was changed inside a service is not known here before a rotation tries it (`changed`).

Each says whose it is (`kind`, backlog 742): own (a person's account; `sso`: the network's), shared (the admins'),
program (a device's or a program's, `who`), emergency (the admins', for when an account does not work).

A password is the answer of this command and of the control page's /api/machines/<name>/logins/<key>, one at a time there,
and of nothing else: never a log, the audit or an error message.
"""
import os
import re

from . import luks, modules as modmod, roles as rolesmod
from .util import KiwiError

COLUMNS = ("SERVICE", "ADDRESS", "USER NAME", "PASSWORD")
ADMINS = "admins"           # who has a shared login and one for emergencies


def for_host(host, role, ms):
    """The logins of one machine whose settings are resolved (roles.resolve_settings), in the
    order of its modules: [{key, module, label, address, user, has_password, password, note, kind, sso, who, changed}].
    `key`: what one is asked by (files-nextcloud.cloud); `changed`: its app has another password than any the network
    had, as the last rotation found (rotate.THEIRS): the one here does not log in.
    Only what is on: a module the machine does not run, or a part of one that is switched
    off, is not in it. The address is that of a site (the names `list` gives as `sites`)
    with the login's path, or empty when nothing serves it."""
    if not role.stack:
        return whose(console(host))
    from . import people, rotate
    people.connected(host.fleet, [host])        # (which apps sign people in with their accounts)
    found = modmod.Renderer(ms).logins(rolesmod.stack_spec(host, role))
    theirs = [k for k in host.fleet.pins() if k.startswith(rotate.THEIRS)] if any(x.get("password") for x in found) else []
    out = [dict(x, has_password=bool(x["password"]), changed="%s%s/%s/%s" % (rotate.THEIRS, host.hostname, x["module"], x.pop("setting", "")) in theirs)
           for x in found]
    return whose(out + console(host) + at_home(host, role, ms) + disk(host))


def whose(rows):
    """The rows, each with its key and whose it is."""
    out, seen = [], set()
    for x in rows:
        key = first = "%s.%s" % (re.sub("[^a-z0-9]+", "-", x["label"].lower()).strip("-"), x["module"])
        n = 1
        while key in seen:
            n += 1
            key = "%s-%d" % (first, n)
        seen.add(key)
        used = x.pop("used_by", "")
        kind = x.get("kind", "own")
        out.append(dict(x, key=key, kind=kind, sso=bool(x.get("sso")), changed=bool(x.get("changed")),
                        who=used if kind == "program" else ADMINS if kind in ("shared", "emergency") else ""))
    return out


def control_page(rows, by_account):
    """The rows with the control page's own as the network has it: admins log in there with their accounts, or all with the
    network password (the module cannot know which)."""
    return [dict(x, **({"kind": "own", "sso": True, "who": "", "note": ""} if by_account else {"kind": "shared", "who": ADMINS}))
            if x["module"] == "control" else x for x in rows]


def one(rows, key):
    """The one login asked for, with its password; KiwiError when there is none by that key, or it has no password here."""
    x = next((x for x in rows if x["key"] == key), None)
    if x is None:
        raise KiwiError("no login %s here" % key)
    if not x["password"]:
        raise KiwiError("%s: no password is kept here" % x["label"])
    return x


def said(login):
    """What the audit log says when a login's password was shown: which app's, and which login. Never the password."""
    if login["module"] == "disk":
        return "LUKS password shown"            # (as the machine's page and Kiwi say it: offboard.knew reads it)
    return "login shown: %s" % ", ".join(x for x in (login["label"], login["user"]) if x)


def admin_password_file(host, own=False):
    """Where the secret store keeps the readable admin password: the machine's own, else the
    fleet's (`kiwi-server secrets admin-password` puts it there; the fleet file keeps its hash)."""
    mine = host.fleet.resolve_path("secrets/admin.%s.password" % host.name)
    return mine if own or os.path.isfile(mine) else host.fleet.resolve_path("secrets/admin.password")


def console(host):
    """The admin user's password, for the machine's screen: from the secret store, else as the
    fleet file still has it written. SSH takes keys only."""
    try:
        with open(admin_password_file(host), encoding="utf-8") as fh:
            pw = fh.read().strip()
    except OSError:
        pw = str((host.cfg.get("admin") or {}).get("password") or "")
    if not pw:
        return []
    return [{"module": "console", "kind": "emergency", "label": "Console password", "address": "", "user": host.admin["user"], "password": pw,
             "has_password": True, "note": CONSOLE_NOTE}]


CONSOLE_NOTE = "At the machine's console (its screen and keyboard). Over SSH the local admin user logs in with its SSH key, never with this."
DISK_NOTE = ("Typed at the machine's console when it starts and nothing unlocks its disk automatically. "
             "Write it down and keep it away from the machine.")


def disk(host):
    """The key of the machine's encrypted disk, for its screen: what is typed when it starts and no
    ring opens it (a power cut with the rings away, or a machine alone with none). Without it
    written down somewhere, a lone machine is lost after a power cut."""
    try:
        key, pending = luks.shown_key(host), luks.pending_key(host)
    except (OSError, KiwiError, KeyError, TypeError, AttributeError):
        key = pending = ""
    row = {"module": "disk", "kind": "emergency", "label": "LUKS password", "address": "", "user": "", "password": key, "has_password": True,
           "note": DISK_NOTE}
    return [row] * bool(key) + [dict(row, label="New LUKS password", password=pending, note=PENDING)] * bool(pending)


PENDING = "Its change was cut off: the disk opens with this one or with the one before. The next apply finishes it."


def at_home(host, role, ms):
    """Not a login, and what people miss most: how the devices at home use a gateway machine.
    Only with a fixed address, since devices are pointed at it. The DNS server is called by its
    module's title (module.yaml)."""
    net = host.cfg.get("network") or {}
    if net.get("dhcp", True) or not net.get("address") or role.node_type == "master":
        return []
    ip = str(net["address"]).split("/")[0]
    if "gateway" in host.modules:
        label, note = "Gateway node", (
            "Not a page. A device that uses %s as its DNS server and as its default gateway is on your network without an "
            "app, has ads blocked, and reaches the Internet through the VPN. Set both on the device, or in your router "
            "for the whole home." % ip)
    elif "dns" in host.modules:
        label, note = ms.get("dns").title, (
            "Not a page. A device that uses %s as its DNS server has ads blocked and finds your network's names. "
            "Set it on the device, or in your router for the whole home." % ip)
    else:
        return []
    return [{"kind": "", "module": "gateway" if "gateway" in host.modules else "dns", "label": label, "address": "", "user": "",
             "password": "", "has_password": False, "note": note}]


def public(logins):
    """The same without the passwords: what `list --porcelain` gives and a page may keep."""
    return [{k: v for k, v in x.items() if k != "password"} for x in logins]


def listed(host, roles, ms):
    """A machine's logins without the passwords, for `list --porcelain`; none when they
    cannot be worked out."""
    try:
        return public(for_host(host, roles[host.role], ms))
    except (KiwiError, KeyError):
        return []


def text(rows):
    """The machines' logins as a short aligned list: a line per service, its note below.
    `rows` is [{name, hostname, logins}]."""
    out = []
    for row in rows:
        if not row.get("logins"):
            continue
        cells = [COLUMNS] + [(x["label"], x["address"] or "-", x["user"] or "-", x["password"] or "-") for x in row["logins"]]
        width = [max(len(c[i]) for c in cells) for i in range(len(COLUMNS) - 1)]
        if out:
            out.append("")
        out.append(row["name"])
        for cell, x in zip(cells, [None] + row["logins"]):
            out.append(("  " + "  ".join(c.ljust(w) for c, w in zip(cell, width)) + "  " + cell[-1]).rstrip())
            if x and x["note"]:
                out.append("      " + x["note"])
    return "\n".join(out)
