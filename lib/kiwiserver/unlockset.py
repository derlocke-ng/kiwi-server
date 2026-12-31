"""Disk unlock's controls: a machine's Tang servers, Required responses, Boot SSH, Allowed networks and Reboot on Tang loss,
set in its row of Disk unlock (the owner, 25 Dec 2026: "do the settings there too ... if it successfully sets a setting and
shows it and it works in the end"). They are the Settings tab's fields (form.py, the Disk unlock section): a control types
into the machine's own form what a person would type there, and the page and Kiwi Server save it as the Settings tab does,
with `validate` last (control.save_settings). What cannot work is refused here first, in words, and nothing is saved.
Like every other setting, it waits for Apply: Apply binds the disk anew (web.APPLY_ONLY)."""

from .util import KiwiError

# a control's `what` -> the Settings tab's field
FIELDS = {"tang-on": ("unlock", "rings"), "tang-off": ("unlock", "rings"), "need": ("unlock", "threshold"),
          "ssh": ("unlock", "ssh"), "from-on": ("unlock", "ssh_from"), "from-off": ("unlock", "ssh_from"),
          "leash": ("unlock", "leash"), "self": ("unlock", "self")}
# Reboot on Tang loss, in minutes, as its pick list offers them (0: off; form.py: at least 5); one set otherwise stays offered
LEASH = (0, 5, 10, 15, 30, 60)
SAVED = "Saved. Apply brings it to %s."


def do(what, value, host):
    """A control's `do` (ui rows; web.page_act and Kiwi Server's ui_action read it back with `parts`)."""
    return "unlock-set:%s:%s:%s" % (what, value, host)


def parts(rest):
    """(what, value, host) of a `do`'s rest: the host last, the value between (an IPv6 network has colons)."""
    bits = rest.split(":")
    if len(bits) < 3:
        return "", "", ""
    return bits[0], ":".join(bits[1:-1]), bits[-1]


def _field(groups, path):
    return next((f for g in groups for f in g["fields"] if tuple(f["path"]) == path), None)


def _now(f):
    return f["value"] if f["value"] is not None else f["inherited"]


def typed(groups, host, what, value):
    """What the control types into the machine's Settings form: {field name: text} for form.changes, or KiwiError with the
    refusal in words. `groups`: form.groups of the machine, as its Settings tab has them."""
    path = FIELDS.get(what)
    f = _field(groups, path) if path else None
    if f is None:
        raise KiwiError("%s has no such setting" % host)
    if what in ("tang-on", "tang-off", "need"):
        rings = list(dict.fromkeys(map(str, _now(_field(groups, ("unlock", "rings"))) or [])))
    if what in ("tang-on", "tang-off"):
        held = {p["value"]: p["on"] for p in f.get("picks") or []}
        if what == "tang-on":
            if value not in held:
                raise KiwiError("no machine of the network runs that Tang server")
            if held[value] == host:
                raise KiwiError("%s runs this Tang server: it cannot unlock itself" % host)
            rings = rings + [value] if value not in rings else rings
        else:
            rings = [r for r in rings if r != value]
            need_f = _field(groups, ("unlock", "threshold"))
            need = int(_now(need_f) or 1) if need_f else 1
            if rings and need > len(rings):
                raise KiwiError("%d Tang servers must answer. Set Required responses to %d first" % (need, len(rings)))
            if not rings and f["inherited"]:
                raise KiwiError("its last Tang server: without one, the network's default ones apply. Change it in Settings")
        return {f["name"]: " ".join(rings)}
    if what == "need":
        try:
            n = int(value)
        except ValueError:
            raise KiwiError("Required responses: a number")
        if not 1 <= n <= max(1, len(rings)):
            raise KiwiError("Required responses: 1 to %d, the number of its Tang servers" % max(1, len(rings)))
        return {f["name"]: str(n)}
    if what == "self":
        if value not in ("updates", "off"):
            raise KiwiError("Self-unlock for updates: on or off")
        return {f["name"]: value}
    if what == "ssh":
        if value not in ("on", "off"):
            raise KiwiError("Boot SSH: on or off")
        return {f["name"]: "yes" if value == "on" else "no"}
    if what in ("from-on", "from-off"):
        import ipaddress
        try:
            net = str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise KiwiError("Allowed networks: a network like 10.8.0.0/16")
        nets = [_net(x) for x in _now(f) or []]           # (as typed on its Settings tab: 192.168.2.7 is 192.168.2.7/32)
        nets = nets + [net] if what == "from-on" and net not in nets else [x for x in nets if x != net] if what == "from-off" else nets
        if not nets and f["inherited"]:
            raise KiwiError("its last network: without one, the network's ones apply. Change it in Settings")
        return {f["name"]: " ".join(nets)}
    # what == "leash"
    try:
        n = int(value)
    except ValueError:
        raise KiwiError("Reboot on Tang loss: minutes")
    if n and not 5 <= n <= 60:
        raise KiwiError("Reboot on Tang loss: 0 (off) or 5 to 60 minutes")
    return {f["name"]: str(n)}


def _net(text):
    import ipaddress
    try:
        return str(ipaddress.ip_network(str(text), strict=False))
    except ValueError:
        return str(text)


def check(m, what, value):
    """What Disk unlock knows that the form does not, refused before anything is saved: Reboot on Tang loss needs a Tang server
    on its LAN (unlock.leash_script says so only at Apply), also when one is turned off while it is on. `m`: the machine's row
    of unlock.picture."""
    if what == "leash" and value not in ("", "0") and not m.get("leash_can"):
        raise KiwiError("Reboot on Tang loss needs a Tang server on its LAN")
    lan = [x["ring"] for x in m.get("rings") or [] if x.get("path") == "the LAN"]
    if what == "tang-off" and m.get("leash_min") and value in lan and len(lan) == 1:
        raise KiwiError("Reboot on Tang loss needs a Tang server on its LAN. Turn it off first")
