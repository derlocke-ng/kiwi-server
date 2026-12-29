"""`kiwi-server logins`: what a person types to get into a machine's services.

A module says in its module.yaml what there is to sign in to (`logins:`, kiwimodules.schema.Login):
a label, the site, the user name and the setting that holds the password. Here a machine's
own values go in: the address, the user name, and the password as the fleet has it, written
in the fleet file or generated from the seed. Nothing is asked of the machine, so a password
that was changed inside a service is not known here.

The passwords are the answer of this command and of the control page's /api/hosts/<name>/logins,
and of nothing else: never a log, the audit or an error message.
"""
import os

from . import luks, modules as modmod, roles as rolesmod
from .util import KiwiError

COLUMNS = ("SERVICE", "ADDRESS", "USER NAME", "PASSWORD")


def for_host(host, role, ms):
    """The logins of one machine whose settings are resolved (roles.resolve_settings), in the
    order of its modules: [{module, label, address, user, has_password, password, note}].
    Only what is on: a module the machine does not run, or a part of one that is switched
    off, is not in it. The address is that of a site (the names `list` gives as `sites`)
    with the login's path, or empty when nothing serves it."""
    if not role.stack:
        return console(host)
    found = modmod.Renderer(ms).logins(rolesmod.stack_spec(host, role))
    return [dict(x, has_password=bool(x["password"])) for x in found] + console(host) + at_home(host, role, ms) + disk(host)


def admin_password_file(host, own=False):
    """Where the secret store keeps the readable admin password: the machine's own, else the
    fleet's (`kiwi-server secrets admin-password` puts it there; the fleet file keeps its hash)."""
    mine = host.fleet.resolve_path("secrets/admin.%s.password" % host.name)
    return mine if own or os.path.isfile(mine) else host.fleet.resolve_path("secrets/admin.password")


def console(host):
    """The admin user's password, for the machine's screen: from the secret store, else as the
    fleet file still has it written. SSH takes keys only."""
    if host.target == "coreos-ram":
        from .targets import ram
        return [{"module": "console", "label": "Console password · %s" % " · ".join(filter(None, (r.get("version"), r["id"]))),
                 "address": "", "user": r["user"], "password": r["password"], "has_password": True,
                 "note": "Use the image number on the machine's screen."} for _, r in ram.consoles(host)]
    try:
        with open(admin_password_file(host), encoding="utf-8") as fh:
            pw = fh.read().strip()
    except OSError:
        pw = str((host.cfg.get("admin") or {}).get("password") or "")
    if not pw:
        return []
    return [{"module": "console", "label": "Console password", "address": "", "user": host.admin["user"], "password": pw,
             "has_password": True, "note": "At the machine's console (its screen and keyboard). Over SSH the local admin "
                                           "user logs in with its SSH key, never with this."}]


def disk(host):
    """The key of the machine's encrypted disk, for its screen: what is typed when it starts and no
    ring opens it (a power cut with the rings away, or a machine alone with none). Without it
    written down somewhere, a lone machine is lost after a power cut."""
    try:
        key = luks.shown_key(host) if host.target == "armbian" else luks.current_key(host)
    except (OSError, KiwiError, KeyError, TypeError, AttributeError):
        key = ""
    if not key:
        return []
    return [{"module": "disk", "label": "LUKS password", "address": "", "user": "", "password": key, "has_password": True,
             "note": "Typed at the machine's console when it starts and nothing unlocks its disk automatically. "
                     "Write it down and keep it away from the machine."}]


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
    return [{"module": "gateway" if "gateway" in host.modules else "dns", "label": label, "address": "", "user": "",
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
