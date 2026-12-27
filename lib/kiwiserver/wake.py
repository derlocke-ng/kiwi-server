"""Wake-on-LAN: a machine on site that is switched off is woken by another machine on its LAN.

Each apply learns the machine's card, its MAC and its address on the LAN into the store
(secrets/macs.json: nothing secret, but kept with the fleet). `network.wol: true` switches
waking on at the card (a drop-in for systemd's 99-default.link, and ethtool now where it is
there). `kiwi-server wake FLEET HOST` asks a machine of the same LAN to send the magic packet:
to the sleeping machine's address, through a neighbour entry that names its MAC for a moment,
so no broadcast is needed (a switch that has not seen that MAC yet passes it to every port,
as it does with any frame for a card it does not know).
"""
import ipaddress
import json
import os
import re
import shlex
import sys
import threading
import time

from . import remote, util
from .util import KiwiError

FILE = "macs.json"
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_LOCK = threading.Lock()

# what the machine tells about its card: the one of the default route
LEARN = ("card=$(ip -o -4 route show default 2>/dev/null | awk '{print $5; exit}'); [ -n \"$card\" ] || exit 0; "
         "printf '%s %s %s\\n' \"$card\" \"$(cat /sys/class/net/$card/address)\" "
         "\"$(ip -o -4 addr show dev \"$card\" scope global | awk '{print $4; exit}')\"; "
         "if [ -d \"/sys/class/net/$card/wireless\" ]; then echo wifi; "
         "elif command -v ethtool >/dev/null 2>&1; then ethtool \"$card\" 2>/dev/null | "
         "sed -n -e 's/^[[:space:]]*Wake-on: /wol /p' -e 's/^[[:space:]]*Supports Wake-on: /wolcan /p'; fi")
DROPIN = "/etc/systemd/network/99-default.link.d/kiwi-wol.conf"
WOL_ON = ("install -d -m 0755 %s && printf '# kiwi-server: network.wol (Wake-on-LAN)\\n[Link]\\nWakeOnLan=magic\\n' > %s; "
          "card=$(ip -o -4 route show default 2>/dev/null | awk '{print $5; exit}'); "
          "if [ -n \"$card\" ] && command -v ethtool >/dev/null 2>&1; then ethtool -s \"$card\" wol g 2>/dev/null || true; fi"
          % (os.path.dirname(DROPIN), DROPIN))
WOL_OFF = "rm -f %s" % DROPIN


def path(fleet):
    return os.path.join(fleet.dir, "secrets", FILE)


def known(fleet):
    try:
        data = json.loads(util.read_text(path(fleet)))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def parse(text):
    """{card, mac, address, wol} of what LEARN printed; {} when nothing fits."""
    out = {}
    for line in str(text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and MAC.match(parts[1].lower()) and not out:
            out = {"card": parts[0], "mac": parts[1].lower(), "address": parts[2] if len(parts) > 2 else ""}
        elif parts[:1] == ["wol"] and out:
            out["wol"] = parts[1] if len(parts) > 1 else ""
        elif parts[:1] == ["wolcan"] and out:
            out["supports"] = parts[1] if len(parts) > 1 else ""
        elif parts == ["wifi"] and out:
            out["wifi"] = True
    return out


def remember(fleet, name, seen, clock=time.time):
    """What an apply learned of a machine's card, into the store."""
    if not seen:
        return
    with _LOCK:
        data = known(fleet)
        data[name] = dict(seen, seen=int(clock()))
        os.makedirs(os.path.dirname(path(fleet)), exist_ok=True)
        util.write_text(path(fleet), json.dumps(data, indent=1, sort_keys=True) + "\n", 0o600)


def heard(fleet, name, said, clock=time.time):
    """Its card's Wake-on-LAN as its report says it (facts' `wol`: "wifi", or what it wakes on now and what it can), into its
    record beside what its apply learned, so that Power on goes by its newest word (able). Written only when it changed, and
    only where the store's folder is there (never a secrets folder made on a plain disk)."""
    words = str(said or "").split()
    if not words or not os.path.isdir(os.path.dirname(path(fleet))):
        return
    got = {"wifi": True} if words == ["wifi"] else {"wol": words[0], "supports": words[1] if len(words) > 1 else ""}
    with _LOCK:
        data = known(fleet)
        was = data.get(name) or {}
        now = dict({k: v for k, v in was.items() if k not in ("wol", "supports", "wifi", "heard")}, **got)
        if now == {k: v for k, v in was.items() if k != "heard"}:
            return
        data[name] = dict(now, heard=int(clock()))
        try:
            util.write_text(path(fleet), json.dumps(data, indent=1, sort_keys=True) + "\n", 0o600)
        except OSError:
            pass


# Power on as the machine last said it can be woken (backlog 459: on a laptop whose card said `Wake-on: d` the job ended
# 'ok' and nothing woke). `why`: "" it wakes on a magic packet; "unknown" it never said (Power on tries); "off" Wake-on-LAN
# off in its settings or at its card; "cannot" its card has none; "wifi" it is on Wi-Fi. `go`: the settings section where it
# is set; `cli`: the terminal's words
CANNOT = {
    "off": ("Wake-on-LAN is off", "Switch it on in its settings, LAN. Some machines need it in their firmware (BIOS/UEFI) too.",
            "Wake-on-LAN is off: network.wol: true, then apply it"),
    "card": ("Wake-on-LAN is off at its card", "Its last report said Wake-on: %s. Its next apply switches it on; some machines "
             "need it in their firmware too.", "its network card has Wake-on-LAN off (Wake-on: %s at its last report): apply it, "
             "or switch it on in its firmware"),
    "cannot": ("Its card cannot do Wake-on-LAN", "Its network card wakes on no magic packet. Its power button starts it.",
               "its network card cannot do Wake-on-LAN (it supports Wake-on: %s)"),
    "wifi": ("On Wi-Fi: Wake-on-LAN needs a cable", "A magic packet wakes a wired network card only. Its power button starts it.",
             "it is on Wi-Fi, and Wake-on-LAN needs a wired network card"),
}


def able(host, seen=None):
    """{can, why, line, info, go, cli}: can Power on wake it, as it last said (its record: an apply's or its report's)?
    Never offered where the packet goes into nothing; a machine that never said is tried, and that is said."""
    seen, on = seen or {}, bool(host.cfg["network"].get("wol"))
    now, supports = str(seen.get("wol") or ""), str(seen.get("supports") or "")

    def no(why, flags="", go=""):
        line, info, cli = CANNOT[why]
        return {"can": False, "why": "off" if why == "card" else why, "line": line, "info": info.replace("%s", flags),
                "go": go, "cli": cli.replace("%s", flags)}
    if seen.get("wifi"):
        return no("wifi")
    if supports and "g" not in supports:
        return no("cannot", supports)
    if "g" in now:
        return {"can": True, "why": "", "line": "", "info": "", "go": "", "cli": ""}
    if now:
        return no("card" if on else "off", now, "base:LAN")
    if on:
        return {"can": True, "why": "unknown", "line": "Not known yet if its card wakes", "go": "",
                "info": "It has not said yet whether its card wakes on a magic packet. Power on tries and says if it came up.",
                "cli": "its card has not said yet whether it wakes on a magic packet"}
    return no("off", go="base:LAN")


WAIT = 300          # seconds Power on waits for the machine to answer after its packet
EVERY = 10          # ...and looks this often
GRACE = 90          # one that waits for unlock after Unlock it too: this long for its Tang servers or the control node


def state(host):
    """How it answers now: "on" (its system takes a login), "waits" (its boot system waits for unlock: the boot key it shows
    is its own), or None (nothing answers)."""
    from . import unlock
    try:
        if unlock.waiting_place(host):
            return "waits"
        tgt = remote.answering(host)
        if tgt:
            remote.run(tgt, "true", timeout=20)
            return "on"
    except (KiwiError, OSError):
        pass
    return None


def came_up(host, look=state, grace=0, limit=WAIT, every=EVERY, clock=time.monotonic, sleep=time.sleep):
    """After its packet: "on", "waits" (it waits for unlock; after Unlock it too only once `grace` seconds did not open it),
    or None when it did not answer within `limit` seconds."""
    end, waited = clock() + limit, None
    while True:
        got = look(host)
        if got == "on":
            return "on"
        if got == "waits":
            waited = clock() if waited is None else waited
            if clock() - waited >= grace:
                return "waits"
        if clock() >= end:
            return "waits" if waited is not None else None
        sleep(every)


def cause(host, seen=None):
    """The likely reason it did not come up after its packet, in words."""
    from . import unlock
    seen = seen or {}
    said = ("Wake-on-LAN may be off in its firmware (BIOS/UEFI), or it has no power" if "g" in str(seen.get("wol") or "") else
            "its card never said whether it wakes on a magic packet; Wake-on-LAN may be off there or in its firmware")
    if unlock._way(host) not in ("not encrypted", "in RAM") and not unlock.takes_password(host):
        said += "; or it waits for its LUKS password at its screen"
    return said


def power_on(fleet, host, mac=None, address=None, via=None, before=None, look=state, limit=WAIT, clock=time.monotonic,
             sleep=time.sleep, reach=None, runner=None):
    """Power on (backlog 459): refused where it cannot be woken (able; --mac: the person names the card), nothing sent to one
    that answers already, else the packet from a machine of its LAN, then waits until it answers. `before`: Unlock it too,
    the names it was done for. "on", "waits" (for unlock), "already", "already-waits"; a KiwiError when it did not come up."""
    seen = known(fleet).get(host.name) or {}
    can = able(host, seen)
    if not can["can"] and not mac:
        raise util.Worded("%s: not woken: %s" % (host.name, can["cli"]), "%s: not woken: %s" % (host.name, can["line"][:1].lower() + can["line"][1:]))
    was = look(host)
    if was:
        return "already" if was == "on" else "already-waits"
    unlocked = before() if before else []
    wake(fleet, host, mac=mac, address=address, via=via, reach=reach, runner=runner)
    util.say("%s: waiting for it to answer (up to %d minutes)" % (host.name, limit // 60))
    got = came_up(host, look, GRACE if host.name in (unlocked or []) else 0, limit, clock=clock, sleep=sleep)
    if got is None:
        raise KiwiError("%s: did not come up within %d minutes: %s" % (host.name, limit // 60, cause(host, seen)))
    return got


def power_on_all(fleet, hosts, via=None, before=None, one=power_on, said=None):
    """Power on for several: at once, each as power_on does it. One that cannot be woken, or did not come up, stops no other.
    `before(host)`: Unlock it too, `said(host, how)`: how it came up; both one at a time. [names] that did not come up; a
    KiwiError when none could be woken."""
    seen, turn, failed, out = known(fleet), threading.Lock(), [], []

    def go(host):
        def unlocks():
            with turn:
                return before(host)
        try:
            got = one(fleet, host, via=via, before=unlocks if before else None)
            with turn:
                if said:
                    said(host, got)
        except KiwiError as e:
            with turn:
                (out if not able(host, seen.get(host.name))["can"] else failed).append(host.name)
                if host.name in failed:         # (an `error:` of its own: the job's row reads why there, jobsummary.reason)
                    print("error: %s" % e, file=sys.stderr, flush=True)
                else:
                    util.say(str(e))
    threads = [threading.Thread(target=go, args=(h,), daemon=True) for h in hosts]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if len(out) == len(hosts):
        raise KiwiError("none of them can be woken: %s" % ", ".join(sorted(out)))
    return sorted(failed)


def after_apply(host, tgt, runner=None):
    """Learn its card, and switch waking on or off at the card as network.wol says."""
    run = runner or remote.run
    wol = bool(host.cfg["network"].get("wol"))
    try:
        seen = parse(run(tgt, (WOL_ON if wol else WOL_OFF) + "; " + LEARN).decode(errors="replace"))
    except KiwiError as e:
        util.warn("%s: its network interface was not checked (Wake-on-LAN): %s" % (host.name, e))
        return
    remember(host.fleet, host.name, seen)
    if wol and seen.get("wol") and "g" not in seen["wol"]:
        util.warn("%s: its network interface %s does not wake on a magic packet yet (Wake-on: %s): the setting takes at its next "
                  "start; some machines also need it switched on in their firmware" % (host.name, seen["card"], seen["wol"]))


def magic(mac):
    """The magic packet: six 0xff, then the MAC sixteen times."""
    raw = bytes.fromhex(mac.replace(":", ""))
    return b"\xff" * 6 + raw * 16


def send_script(address, mac):
    """For the machine that wakes another one: the packet to its address on the LAN, through a
    neighbour entry naming its MAC for that moment; refused when the address is not on the LAN."""
    esc = "".join("\\x%02x" % b for b in magic(mac))
    body = ("set -e; route=$(ip -o route get %(a)s); case \"$route\" in *' via '*) echo 'not on this LAN' >&2; exit 4;; esac; "
            "dev=$(printf '%%s' \"$route\" | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p'); [ -n \"$dev\" ] || exit 4; "
            "ip neigh replace %(a)s lladdr %(m)s dev \"$dev\" nud permanent; "
            "for i in 1 2 3; do printf '%(p)s' > /dev/udp/%(a)s/9 || true; sleep 0.2; done; "
            "ip neigh del %(a)s dev \"$dev\" 2>/dev/null || true; echo \"sent on $dev\""
            % {"a": address, "m": mac, "p": esc})
    return "bash -c " + shlex.quote(body)


def target(fleet, host, mac=None, address=None):
    """(mac, address on its LAN) of a machine to wake: given, from the fleet file, else as learned."""
    seen = known(fleet).get(host.name) or {}
    net = host.cfg["network"]
    mac = str(mac or net.get("mac") or seen.get("mac") or "").lower()
    if not MAC.match(mac):
        raise util.Worded("%s: its MAC is not known: it is learned at an apply, or give network.mac (or --mac aa:bb:cc:dd:ee:ff)"
                          % host.name, "%s: its MAC address is not known yet: its next apply learns it" % host.name)
    addr = address or (str(net.get("address") or "") if not net.get("dhcp", True) else "") or seen.get("address") or ""
    if not addr:
        raise KiwiError("%s: its address on the LAN is not known: give --address" % host.name)
    return mac, str(ipaddress.ip_interface(addr).ip), ipaddress.ip_interface(addr).network if "/" in addr else None


def wakers(fleet, host, net, via=None):
    """The machines that may send it: --via, else those at its site with an address in its LAN. Its site and theirs:
    where each reports from (cli.site_of), so a machine carried to another site is woken there."""
    from .cli import site_of
    if via:
        if via not in fleet.hosts:
            raise KiwiError("no machine called %s" % via)
        return [fleet.hosts[via]]
    site = site_of(host)
    seen = known(fleet)
    out = []
    for h in fleet.hosts.values():
        if h.name == host.name or h.standby_of or site_of(h) != site:
            continue
        a = (str(h.cfg["network"].get("address") or "") if not h.cfg["network"].get("dhcp", True) else "") \
            or (seen.get(h.name) or {}).get("address") or ""
        try:
            if a and (net is None or ipaddress.ip_interface(a).ip in net):
                out.append(h)
        except ValueError:
            continue
    return out


def wake(fleet, host, mac=None, address=None, via=None, reach=None, runner=None):
    """Send the magic packet from the first machine of its LAN that answers. The name of that one."""
    mac, addr, net = target(fleet, host, mac, address)
    run, reach = runner or remote.run, reach or remote.reach
    tried = []
    for w in wakers(fleet, host, net, via):
        try:
            out = run(reach(w), send_script(addr, mac)).decode(errors="replace").strip()
        except KiwiError as e:
            tried.append("%s (%s)" % (w.name, str(e).splitlines()[-1] if str(e) else "no answer"))
            continue
        util.say("%s: packet sent from %s (%s, %s)" % (host.name, w.name, mac, out or "sent"))
        return w.name
    raise KiwiError("%s: no machine of its LAN sent the packet%s" % (host.name, ": " + "; ".join(tried) if tried else
                                                                     " (none at its site with an address in its LAN: --via NAME)"))
