"""Wake-on-LAN: a machine on site that is switched off is woken by another machine on its LAN.

Each apply learns the machine's card, its MAC and its address on the LAN into the store
(secrets/macs.json: nothing secret, but kept with the fleet). `network.wol: true` switches
waking on at the card: a step of its role (role_lines), so the machine takes it itself, as any
other setting (a drop-in for systemd's 99-default.link, and ethtool now where it is there).
`kiwi-server wake FLEET HOST` asks a machine of the same LAN to send the magic packet: to the
sleeping machine's address, through a neighbour entry that names its MAC for a moment, so no
broadcast is needed (a switch that has not seen that MAC yet passes it to every port, as it does
with any frame for a card it does not know). While it does not answer the next machine of its LAN
sends one, and one goes to every card (the Ethernet broadcast address in that entry). Whether a
machine wakes only a try shows: its record keeps how the last one ended (tried), and Power on is
promised only for one that has come up by it (backlog 459, the test on a board of 27 Dec 2026).
"""
import functools
import ipaddress
import json
import os
import re
import shlex
import sys
import threading
import time

from . import targets as systems
from . import facts, remote, util
from .util import KiwiError

FILE = "macs.json"
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_LOCK = threading.Lock()

# what the machine tells about its card: the one of the default route, and its other wired ones (facts.OTHER_CARDS)
LEARN = (facts.OTHER_CARDS + "\n"
         "card=$(ip -o -4 route show default 2>/dev/null | awk '{print $5; exit}'); [ -n \"$card\" ] || exit 0; "
         "printf '%s %s %s\\n' \"$card\" \"$(cat /sys/class/net/$card/address)\" "
         "\"$(ip -o -4 addr show dev \"$card\" scope global | awk '{print $4; exit}')\"; "
         "if [ -d \"/sys/class/net/$card/wireless\" ]; then echo wifi; "
         "elif command -v ethtool >/dev/null 2>&1; then ethtool \"$card\" 2>/dev/null | "
         "sed -n -e 's/^[[:space:]]*Wake-on: /wol /p' -e 's/^[[:space:]]*Supports Wake-on: /wolcan /p'; fi; other_cards \"$card\"; "
         # (a board starts from a device tree, without UEFI: is_board)
         "if [ -d /sys/firmware/devicetree/base ] && [ ! -d /sys/firmware/efi ]; then echo board; else echo pc; fi")
DROPIN = "/etc/systemd/network/99-default.link.d/kiwi-wol.conf"
KEPT = ("board", "woken", "failed")     # of a machine's record: what stays when only its card's word is newer (heard)


def role_lines():
    """The role script's part for network.wol: waking on at its wired network cards, now and at every start. In the role, so
    that a saved setting reaches the card the way every other one does, with the machine's next report (27 Dec 2026: it was a
    step of an apply over SSH only; the page said "takes it within a minute", and the card stayed off). Off: the drop-in goes,
    and the card is as its driver sets it from the next start. KS_WOL_FILE, KS_WOL_CARDS, KS_WOL_OWNER: for the tests."""
    return ["# ---- Wake-on-LAN (fleet.yaml network.wol) ---------------------------------",
            "ks_wol() {",
            "    local f=${KS_WOL_FILE:-%s} d" % DROPIN,
            "    if [[ ${KS_WOL:-0} != 1 ]]; then",
            "        [[ -e $f ]] || return 0",
            "        rm -f \"$f\"",
            "        ks_say \"Wake-on-LAN off from its next start\"",
            "        return 0",
            "    fi",
            "    ks_write \"$f\" 0644 \"${KS_WOL_OWNER:-root:root}\" \\",
            "        <<< $'# kiwi-server: network.wol (Wake-on-LAN)\\n[Link]\\nWakeOnLan=magic'",
            "    # now too, at every wired card, as the drop-in does at the next start: which one wakes it is found after",
            "    command -v ethtool >/dev/null 2>&1 || { ks_say \"Wake-on-LAN on from its next start (no ethtool here)\"; return 0; }",
            "    for d in \"${KS_WOL_CARDS:-/sys/class/net}\"/*; do",
            "        [[ -e $d/device && ! -d $d/wireless ]] || continue",
            "        ethtool -s \"${d##*/}\" wol g 2>/dev/null || ks_say \"${d##*/}: does not take Wake-on-LAN\"",
            "    done",
            "}", ""]


def path(fleet):
    return os.path.join(fleet.dir, "secrets", FILE)


def known(fleet):
    try:
        data = json.loads(util.read_text(path(fleet)))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def parse(text):
    """{card, mac, address, wol} of what LEARN printed, of the card that can wake it (pick); {} when nothing fits."""
    out, others, board = {}, [], None
    for line in str(text or "").splitlines():
        parts = line.split()
        if parts[:1] == ["other"] and out:
            if len(parts) >= 7 and MAC.match(parts[6].lower()):
                others.append(dict(_said(parts[2:6]), card=parts[1], mac=parts[6].lower(), address=parts[7] if len(parts) > 7 else ""))
        elif len(parts) >= 2 and MAC.match(parts[1].lower()) and not out:
            out = {"card": parts[0], "mac": parts[1].lower(), "address": parts[2] if len(parts) > 2 else ""}
        elif parts[:1] == ["wol"] and out:
            out["wol"] = parts[1] if len(parts) > 1 else ""
        elif parts[:1] == ["wolcan"] and out:
            out["supports"] = parts[1] if len(parts) > 1 else ""
        elif parts == ["wifi"] and out:
            out["wifi"] = True
        elif parts in (["board"], ["pc"]):
            board = parts == ["board"]
    out = pick([out] + others) if others else out
    return dict(out, board=board) if out and board is not None else out


def _said(words):
    """{link, lan, wol, supports} of a card as facts.OTHER_CARDS says it: LINK LAN WOL SUPPORTED."""
    link, lan, wol, supports = ["" if x == "-" else x for x in words]
    return {"link": link == "1", "lan": lan, "wol": wol, "supports": supports}


def pick(cards):
    """The record of the card that wakes the machine. `cards`: its default route's first, then its other wired ones. The first
    one, unless it said that it cannot (no magic packet, or Wi-Fi): then another that can, with a cable, on the same LAN: the
    same subnet, or no address of its own. One without an address is taken because its LAN is not known from the machine: the
    packet goes out on the first card's LAN, and Power on says when the machine did not come up. One on another subnet never is.
    `cards` stays in it (a report's newer word: heard), `instead` is the first card where another wakes it, and `spare` one
    that could but has no cable ("cable") or is on another LAN ("lan")."""
    first, others = cards[0], [c for c in cards[1:] if "g" in c["supports"]]
    out = dict(first, cards=cards)
    if not first.get("wifi") and ("g" in str(first.get("supports") or "") or not first.get("supports")):
        return out
    fit = sorted((c for c in others if c["link"] and c["lan"] != "0"), key=lambda c: (c["lan"] != "1", "g" not in c["wol"], c["card"]))
    if fit:
        c = fit[0]          # (the packet needs an address of that LAN: the first card's, where it has none)
        return {"card": c["card"], "mac": c["mac"], "address": c["address"] or first.get("address") or "", "wol": c["wol"],
                "supports": c["supports"], "cards": cards, "instead": {"card": first["card"], "mac": first["mac"]}}
    left = sorted(others, key=lambda c: (c["link"], c["card"]))
    return dict(out, spare={"card": left[0]["card"], "why": "lan" if left[0]["link"] else "cable"}) if left else out


def remember(fleet, name, seen, clock=time.time):
    """What an apply learned of a machine's card, into the store."""
    if not seen:
        return
    with _LOCK:
        data = known(fleet)
        was = data.get(name) or {}
        data[name] = dict(seen, seen=int(clock()), **{k: was[k] for k in ("woken", "failed") if k in was})
        os.makedirs(os.path.dirname(path(fleet)), exist_ok=True)
        util.write_text(path(fleet), json.dumps(data, indent=1, sort_keys=True) + "\n", 0o600)


def heard(fleet, name, said, cards="", clock=time.time):
    """Its card's Wake-on-LAN as its report says it (facts' `wol`: "wifi", or what it wakes on now and what it can), into its
    record beside what its apply learned, so that Power on goes by its newest word (able). Written only when it changed, and
    only where the store's folder is there (never a secrets folder made on a plain disk). `cards`: facts' `wolcards`, what its
    other wired cards said; their MACs are its apply's, so a card no apply has seen is left out."""
    words = str(said or "").split()
    if not words or not os.path.isdir(os.path.dirname(path(fleet))):
        return
    got = {"wifi": True} if words == ["wifi"] else {"wol": words[0], "supports": words[1] if len(words) > 1 else ""}
    with _LOCK:
        data = known(fleet)
        was = data.get(name) or {}
        first, *others = str(cards or "").split(";")
        if was.get("cards") and was["cards"][0].get("card") == first:
            new = {x.split()[0]: _said(x.split()[1:]) for x in others if len(x.split()) == 5}
            head = dict({k: v for k, v in was["cards"][0].items() if k not in ("wol", "supports", "wifi")}, **got)
            now = dict(pick([head] + [dict(c, **new[c["card"]]) for c in was["cards"][1:] if c["card"] in new]),
                       **{k: was[k] for k in ("seen",) + KEPT if k in was})
        else:
            now = dict({k: v for k, v in was.items() if k not in ("wol", "supports", "wifi", "heard")}, **got)
        if now == {k: v for k, v in was.items() if k != "heard"}:
            return
        data[name] = dict(now, heard=int(clock()))
        try:
            util.write_text(path(fleet), json.dumps(data, indent=1, sort_keys=True) + "\n", 0o600)
        except OSError:
            pass


def tried(fleet, name, mac, by, woke, clock=time.time):
    """How Power on ended after its packets, into the machine's record: `woken`, or `failed`, as {at, mac, by: the machines
    that sent one}. A failed try stays until the next one that works; the last one that worked stays beside it."""
    if not os.path.isdir(os.path.dirname(path(fleet))):
        return                  # (as heard: never a secrets folder made on a plain disk)
    with _LOCK:
        data = known(fleet)
        now = {k: v for k, v in (data.get(name) or {}).items() if k != "failed"}
        now["woken" if woke else "failed"] = {"at": int(clock()), "mac": mac, "by": list(by)}
        data[name] = now
        try:
            util.write_text(path(fleet), json.dumps(data, indent=1, sort_keys=True) + "\n", 0o600)
        except OSError as e:
            util.warn("%s: how Power on ended was not kept: %s" % (name, e))


def came(host, seen):
    """(the last try that worked, the one that failed since) of its record, each None without one. Only for the card the
    packet goes to now: another card, or another mainboard in its place, was never tried."""
    macs = {str((seen or {}).get("mac") or ""), str(host.cfg["network"].get("mac") or "").lower()} - {""}
    return tuple(r if isinstance(r, dict) and r.get("mac") in macs else None for r in ((seen or {}).get("woken"), (seen or {}).get("failed")))


def is_board(host, seen=None):
    """Is it a board, which has no BIOS/UEFI to switch waking on in? Armbian's image, or its own word at an apply (LEARN: it
    starts from a device tree; one adopted with its Debian is no `target: armbian`). None: it has not said."""
    return True if systems.get(host.target).MEDIA == "board" else (seen or {}).get("board")


# what waking hangs on beside the setting, by the kind of machine (is_board)
FIRMWARE = {False: "Some machines need it in their firmware (BIOS/UEFI) too.",
            True: "Many boards cannot be woken once they are switched off.",
            None: "Not every machine can be woken once it is switched off."}
FIRMWARE_CLI = {k: v[0].lower() + v[1:].rstrip(".") for k, v in FIRMWARE.items()}
BY_HAND = "someone may have to switch it on by hand"
BY_HAND_LINE = "Someone may have to switch it on by hand."

# Power on as the machine last said it can be woken (backlog 459: on a laptop whose card said `Wake-on: d` the job ended
# 'ok' and nothing woke). `why`: "" it wakes on a magic packet; "unknown" it never said (Power on tries); "off" Wake-on-LAN
# off in its settings or at its card; "cannot" its card has none; "wifi" it is on Wi-Fi. `go`: the settings section where it
# is set; `cli`: the terminal's words
CANNOT = {
    "off": ("Wake-on-LAN is off", "Switch it on in its settings, LAN. {firmware}",
            "Wake-on-LAN is off: network.wol: true, then apply it"),
    "card": ("Wake-on-LAN is off at its card", "Its last report said Wake-on: %s. It takes the setting within minutes. {firmware}",
             "its network card has Wake-on-LAN off (Wake-on: %s at its last report): it takes the setting within minutes, or with "
             "an apply; {cli}"),
    "cannot": ("Its card cannot do Wake-on-LAN", "Its network card wakes on no magic packet. Its power button starts it.",
               "its network card cannot do Wake-on-LAN (it supports Wake-on: %s)"),
    "wifi": ("On Wi-Fi: Wake-on-LAN needs a cable", "A magic packet wakes a wired network card only. Its power button starts it.",
             "it is on Wi-Fi, and Wake-on-LAN needs a wired network card"),
    # another card could (pick's `spare`): %s is its name
    "cable": ("Its card %s has no cable", "%s can do Wake-on-LAN and needs a LAN cable. The card it uses now cannot.",
              "its network card %s can do Wake-on-LAN but has no cable; the card it uses now cannot"),
    "lan": ("Its card %s is on another LAN", "%s can do Wake-on-LAN, but not from this LAN. The card it uses here cannot.",
            "its network card %s can do Wake-on-LAN but is on another LAN; the card it uses here cannot"),
}


def able(host, seen=None):
    """{can, why, line, info, go, cli, woken, failed}: can Power on wake it, as it last said (its record: an apply's or its
    report's)? Never offered where the packet goes into nothing; a machine that never said is tried, and that is said.
    `woken`, `failed`: the day of the last try that worked, and of one that failed since ("" for none). Only one that has
    come up by it is said to wake; the others are offered it as well, with what may be needed then."""
    seen, on, board = seen or {}, bool(host.cfg["network"].get("wol")), is_board(host, seen)
    woken, failed = [util.at(r["at"], "%-d %b %Y") if r else "" for r in came(host, seen)]
    now, supports = str(seen.get("wol") or ""), str(seen.get("supports") or "")

    def no(why, flags="", go=""):
        line, info, cli = [x.replace("%s", flags).replace("{firmware}", FIRMWARE[board]).replace("{cli}", FIRMWARE_CLI[board])
                           for x in CANNOT[why]]
        return {"can": False, "why": "off" if why == "card" else why, "line": line, "info": info, "go": go, "cli": cli,
                "woken": woken, "failed": failed}

    def yes(why="", line="", info="", cli=""):
        if failed:              # (its own words before anything its card says)
            line = "Did not work on %s" % failed
            info = ("It worked on %s. " % woken if woken else "Wake-on-LAN may be off in its firmware (BIOS/UEFI). " if board is False
                    else FIRMWARE[board] + " ") + BY_HAND_LINE
        return {"can": True, "why": why, "line": line, "info": info, "go": "", "cli": cli, "woken": woken, "failed": failed}
    if seen.get("spare"):
        return no(seen["spare"]["why"], seen["spare"]["card"])
    if seen.get("wifi"):
        return no("wifi")
    if supports and "g" not in supports:
        return no("cannot", supports)
    if "g" in now:
        card, first = seen.get("card"), (seen.get("instead") or {}).get("card")
        cli = "its network card %s can wake it; %s cannot" % (card, first) if first else ""
        if woken:                       # (another card than its default route's: said, so that nobody pulls its cable)
            return yes("", "Its card %s wakes it" % card, "Its card %s cannot do Wake-on-LAN. Leave the LAN cable in %s." % (first, card),
                       cli) if first else yes()
        return yes("", "Has not worked for it yet", ("Its card %s can wake it: leave its LAN cable in. " % card if first else
                   FIRMWARE[board] + " ") + BY_HAND_LINE, cli)
    if now:
        return no("card" if on else "off", now, "base:LAN")
    if on and woken:                    # (it never says, and it has come up)
        return yes()
    if on:
        return yes("unknown", "Not known yet if its card wakes", "It has not said yet whether its card wakes on a magic packet. Power "
                   "on tries and says if it came up.", "its card has not said yet whether it wakes on a magic packet")
    return no("off", go="base:LAN")


WAIT = 300          # seconds Power on waits for the machine to answer after its packet
EVERY = 10          # ...and looks this often
TRY = 60            # seconds it gets to answer one packet before the next one is sent (from another machine, or to every card)
LAST = 90           # ...and none with less than this left: a machine takes about that long to start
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


def came_up(host, look=state, grace=0, limit=WAIT, every=EVERY, clock=time.monotonic, sleep=time.sleep, again=None):
    """After its packet: "on", "waits" (it waits for unlock; after Unlock it too only once `grace` seconds did not open it),
    or None when it did not answer within `limit` seconds. `again`: sends the next packet while nothing answers, every TRY
    seconds as long as the machine has time left to start; False when there is none left."""
    end, waited, due = clock() + limit, None, clock() + TRY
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
        if again and waited is None and clock() >= due and end - clock() >= LAST:
            again = again if again() else None
            due = clock() + TRY
        sleep(every)


def cause(host, seen=None):
    """The likely reason it did not come up after its packet, in words."""
    from . import unlock
    seen = seen or {}
    said = ("it has come up by Power on before; it may have no power or no LAN cable" if came(host, seen)[0] else
            FIRMWARE_CLI[is_board(host, seen)] + ", or it has no power" if is_board(host, seen) is not False else
            "Wake-on-LAN may be off in its firmware (BIOS/UEFI), or it has no power" if "g" in str(seen.get("wol") or "") else
            "its card never said whether it wakes on a magic packet; Wake-on-LAN may be off there or in its firmware")
    if unlock._way(host) not in ("not encrypted", "in RAM") and not unlock.password_reaches(host):
        said += "; or it waits for its LUKS password at its screen"
    return said


def power_on(fleet, host, mac=None, address=None, via=None, before=None, look=state, limit=WAIT, clock=time.monotonic,
             sleep=time.sleep, reach=None, runner=None, now=time.time):
    """Power on (backlog 459): refused where it cannot be woken (able; --mac: the person names the card), nothing sent to one
    that answers already, else the packet from a machine of its LAN, then waits until it answers. `before`: Unlock it too,
    the names it was done for. "on", "waits" (for unlock), "already", "already-waits"; a KiwiError when it did not come up.
    While it does not answer the next machine of its LAN sends the packet, and after two of them (or the only one) one goes
    to every card. How it ended goes into its record (tried)."""
    seen = known(fleet).get(host.name) or {}
    can = able(host, seen)
    if not can["can"] and not mac:
        raise util.Worded("%s: not woken: %s" % (host.name, can["cli"]), "%s: not woken: %s" % (host.name, can["line"][:1].lower() + can["line"][1:]))
    was = look(host)
    if was:
        return "already" if was == "on" else "already-waits"
    if seen.get("instead") and not mac and can["cli"]:
        util.say("%s: %s" % (host.name, can["cli"]))
    post = Post(fleet, host, mac=mac, address=address, via=via, reach=reach, runner=runner)
    post.first()
    # Open the window only once a packet went out. It can outlast the wait below.
    unlocked = before() if before else []
    util.say("%s: waiting for it to answer (up to %d minutes)" % (host.name, limit // 60))
    got = came_up(host, look, GRACE if host.name in (unlocked or []) else 0, limit, clock=clock, sleep=sleep, again=post.again)
    tried(fleet, host.name, post.mac, post.sent, got is not None, clock=now)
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
    """Learn its card, after its role switched waking on or off there as network.wol says (role_lines)."""
    run = runner or remote.run
    wol = bool(host.cfg["network"].get("wol"))
    try:
        seen = parse(run(tgt, LEARN).decode(errors="replace"))
    except KiwiError as e:
        util.warn("%s: its network interface was not checked (Wake-on-LAN): %s" % (host.name, e))
        return
    remember(host.fleet, host.name, seen)
    if wol and seen.get("wol") and "g" not in seen["wol"]:
        util.warn("%s: its network interface %s does not wake on a magic packet yet (Wake-on: %s): some take the setting at their "
                  "next start; %s" % (host.name, seen["card"], seen["wol"], FIRMWARE_CLI[is_board(host, seen)]))


def magic(mac):
    """The magic packet: six 0xff, then the MAC sixteen times."""
    raw = bytes.fromhex(mac.replace(":", ""))
    return b"\xff" * 6 + raw * 16


def send_script(address, mac, everyone=False):
    """For the machine that wakes another one: the packet to its address on the LAN, through a
    neighbour entry naming its MAC for that moment; refused when the address is not on the LAN.
    `everyone`: the entry names the Ethernet broadcast address, so that the frame goes to every card of the LAN."""
    esc = "".join("\\x%02x" % b for b in magic(mac))
    body = ("set -e; route=$(ip -o route get %(a)s); case \"$route\" in *' via '*) echo 'not on this LAN' >&2; exit 4;; esac; "
            "dev=$(printf '%%s' \"$route\" | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p'); [ -n \"$dev\" ] || exit 4; "
            "ip neigh replace %(a)s lladdr %(m)s dev \"$dev\" nud permanent; "
            "for i in 1 2 3; do printf '%(p)s' > /dev/udp/%(a)s/9 || true; sleep 0.2; done; "
            "ip neigh del %(a)s dev \"$dev\" 2>/dev/null || true; echo \"sent on $dev\""
            % {"a": address, "m": "ff:ff:ff:ff:ff:ff" if everyone else mac, "p": esc})
    return "bash -c " + shlex.quote(body)


def target(fleet, host, mac=None, address=None):
    """(mac, address on its LAN) of a machine to wake: given, from the fleet file, else as learned."""
    seen = known(fleet).get(host.name) or {}
    net = host.cfg["network"]
    named = str(net.get("mac") or "").lower()
    if named and named == (seen.get("instead") or {}).get("mac"):       # (its first card's, which cannot wake it: the one that can)
        named = ""
    mac = str(mac or named or seen.get("mac") or "").lower()
    if not MAC.match(mac):
        raise util.Worded("%s: its MAC is not known: it is learned at an apply, or give network.mac (or --mac aa:bb:cc:dd:ee:ff)"
                          % host.name, "%s: its MAC address is not known yet: its next apply learns it" % host.name)
    addr = address or (str(net.get("address") or "") if not net.get("dhcp", True) else "") or seen.get("address") or ""
    if not addr:
        raise KiwiError("%s: its address on the LAN is not known: give --address" % host.name)
    return mac, str(ipaddress.ip_interface(addr).ip), ipaddress.ip_interface(addr).network if "/" in addr else None


# a virtual machine by its card's MAC: QEMU/libvirt, VMware, VirtualBox, Hyper-V, Xen, Proxmox
VIRTUAL = ("52:54:00:", "00:0c:29:", "00:50:56:", "08:00:27:", "00:15:5d:", "00:16:3e:", "bc:24:11:")


def wakers(fleet, host, net, via=None, address=""):
    """The machines that may send it, the likeliest first: --via, else those at its site with an address in its LAN. Its site
    and theirs: where each reports from (cli.site_of), so a machine carried to another site is woken there. First who sent
    the packets it came up by; then who has its subnet, before one whose own subnet leaves it out (that one's route goes
    through a router); a real machine before one known to be virtual (its host's bridge stands between: 27 Dec 2026, a
    virtual master sent it while two boards stood on the same switch); the site's gateway; a node before a master."""
    from .bootrelay import _is_gateway
    from .cli import site_of
    if via:
        if via not in fleet.hosts:
            raise KiwiError("no machine called %s" % via)
        return [fleet.hosts[via]]
    site = site_of(host)
    seen = known(fleet)
    by = (came(host, seen.get(host.name))[0] or {}).get("by") or []
    out = []
    for h in fleet.hosts.values():
        if h.name == host.name or h.standby_of or site_of(h) != site:
            continue
        a = (str(h.cfg["network"].get("address") or "") if not h.cfg["network"].get("dhcp", True) else "") \
            or (seen.get(h.name) or {}).get("address") or ""
        try:
            if a and (net is None or ipaddress.ip_interface(a).ip in net):
                own = ipaddress.ip_interface(a).network
                near = own == net or bool(address and "/" in a and ipaddress.ip_address(address) in own)
                virtual = str((seen.get(h.name) or {}).get("mac") or "").startswith(VIRTUAL)
                out.append(((h.name not in by, not near, virtual, not _is_gateway(h), h.role == "master"), h))
        except ValueError:
            continue
    return [h for _key, h in sorted(out, key=lambda x: x[0])]       # (alike: in the fleet's order)


class Post:
    """The packets of one Power on: each from the next machine of its LAN that sends it, one of them to every card. Each one,
    and each machine that did not send, is a line of the job's log. `sent`: the machines that sent one."""

    def __init__(self, fleet, host, mac=None, address=None, via=None, reach=None, runner=None):
        self.host = host
        self.mac, self.addr, net = target(fleet, host, mac, address)
        self.left = wakers(fleet, host, net, via, self.addr)
        self.run, self.reach = runner or functools.partial(remote.run, timeout=30), reach or remote.reach
        self.sent, self.refused, self.everyone, self.one = [], [], False, None

    def _send(self, w, everyone=False):
        try:
            out = self.run(self.reach(w), send_script(self.addr, self.mac, everyone)).decode(errors="replace").strip()
        except KiwiError as e:
            why = str(e).splitlines()[-1] if str(e) else "no answer"
            self.refused.append("%s (%s)" % (w.name, why))
            util.say("%s: %s did not send the packet: %s" % (self.host.name, w.name, why))
            return False
        util.say("%s: packet sent from %s (%s%s, %s)" % (self.host.name, w.name, self.mac, ", as a broadcast" if everyone else "", out or "sent"))
        self.one = self.one or w          # (it can send: the broadcast goes out there)
        if w.name not in self.sent:
            self.sent.append(w.name)
        return True

    def _next(self, most=None):
        """From the next machine that sends it, of `most` asked."""
        ask, self.left = self.left[:most], self.left[len(self.left[:most]):]
        while ask:
            if self._send(ask.pop(0)):
                self.left = ask + self.left
                return True
        return False

    def first(self):
        if not self._next():
            raise KiwiError("%s: no machine of its LAN sent the packet%s" % (self.host.name, ": " + "; ".join(self.refused) if self.refused else
                                                                             " (none at its site with an address in its LAN: --via NAME)"))
        return self.sent[0]

    def again(self):
        """The next one, while it does not answer: from the next machine, then to every card, then from the ones after. Two
        machines are asked at a time, so that a LAN of machines that are off does not stretch the wait. False: none is left."""
        if self.everyone and not self.left:
            return False
        util.say("%s: no answer yet" % self.host.name)
        if len(self.sent) < 2 and self._next(2):
            return True
        if not self.everyone:
            self.everyone = True
            if self._send(self.one, everyone=True):
                return True
        self._next(2)
        return True


def wake(fleet, host, mac=None, address=None, via=None, reach=None, runner=None):
    """Send the magic packet from the first machine of its LAN that answers. The name of that one."""
    return Post(fleet, host, mac=mac, address=address, via=via, reach=reach, runner=runner).first()
