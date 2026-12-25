#!/usr/bin/env python3
"""kiwi-killswitch together with the network's agents on a managed desktop: one full test, a step at a time.

    tests/drills/killswitch-full.py STEP… --out DIR [--desk office-2] [--vmhost sh3] [--checker check-pcap.py]
        [--luks-file FILE] [--hook 'CMD {action} {value}' | --manual] [--allow ADDRESS[:PORT]]…
    tests/drills/killswitch-full.py list | nic | check | --self-test

Needs a managed desktop on a VM of VMHOST (managed-desktop.py makes one, its ssh key is taken from there): locked by its
network to mode full, on two masters, kiwi-killswitch armed, and its Management Networks naming VMHOST's network (the way
in for this drill; step F9 takes it away for a while and looks whether the LAN is closed). Test networks only.

Each step is judged from three sides:
  outside  every frame of the VM's network card, written by QEMU itself (filter-dump) from before the step, on a paused VM
           from before power-on. `--checker` (check-pcap.py of the kill switch's own tests) lists every flow that is not
           DHCP, ARP, neighbour discovery or WireGuard to a master. Exit 2 of it ("cannot say") is never a pass
  inside   two loggers in the desktop's RAM: three probes twice a second (an Internet address, an Internet name, a
           service of the network by name; a name looked up past the cache as a fourth) and `kiwi-killswitch status` once
           a second
  between  did the status say protected while the capture lists a foreign flow, or blocking while every probe answered

and ends by putting things back: the status says protected, mode full, locked, and every probe answers. If it cannot, the
run stops and says what state the desktop is in. Per step a folder in DIR (the capture, both logs, the journal of that
time, summary.txt) and one line in DIR/RESULTS.md: step | done | expected | happened | seconds without a connection | leaks.

Steps that need the desktop only (`list` names them all): B1-B8 (disturbance), F1-F11 (a person who tries, as the admin
without sudo and as root), A1 (cold boot; --luks-file: its LUKS password in a file in RAM, typed on the VM's keyboard,
shown nowhere), A4 (the kill switch taken off and installed again beside the agent). Steps that act on the network
(a master, the control node, a site's gateway): A2, A3, C1-C8, D1-D4, E1-E5, G1. This drill never talks to the control
node itself: for each such action it runs --hook with {action} and {value} filled in, or with --manual says what to do
and waits for Enter. The 2 s after the card lost its link, got it back or had its cable moved are cut out of the capture
and judged alone (window-NAME.txt). A step run again keeps the folder of the run before (B1.2); --tag names a round.

`nic` once before the first step: QEMU's filter-dump refuses a card with vhost ("Vhost is not supported"), so the VM is
defined with <driver name='qemu'/> on its card, and the card of a running VM is swapped for such a one (a second without
a card). QEMU may write only into its own folder on VMHOST (AppArmor): the capture is taken from there.

First run on 22 December 2026 (kiwi-killswitch 0.4.4, desktop agent 35, a Bluefin desktop on two masters): nothing left
in any step the kill switch held; an emptied or deleted network file left the agent on file version 1 for good, a file
edited by root was not put back, the firewall table deleted by root was back after 8 s (three flows left), and after
panic nothing brought the protection back."""
import argparse
import collections
import ipaddress
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deskvm import Vm, until  # noqa: E402

RAM = "/dev/shm/kiwi-ks-drill"          # the loggers and what they write, on the desktop
SOUND = {"armed": "true", "enforcing": "true", "state": "protected", "network_mode": "full", "network_locked": "true", "pending": "0"}

PROBES_SH = r"""#!/bin/bash
# probes.sh LOG NAME=TARGET...: each target twice a second (as rolling-masters.sh's client); a line per try:
# START NAME ok|fail CODE END. NAME dns: TARGET looked up past the cache; any other: curl's exit code
export LC_ALL=C
log=$1; shift
one() {
    local name=${1%%=*} target=${1#*=} t rc
    while :; do
        t=$EPOCHREALTIME
        if [ "$name" = dns ]; then timeout 2 resolvectl query --cache=no --legend=no -4 "$target" >/dev/null 2>&1; rc=$?
        else curl -sk -o /dev/null -m 2 "$target"; rc=$?; fi
        if [ "$rc" = 0 ]; then echo "$t $name ok 0 $EPOCHREALTIME"; else echo "$t $name fail $rc $EPOCHREALTIME"; fi
        sleep 0.5
    done >> "$log"
}
for p; do one "$p" & done
wait
"""

STATUS_SH = r"""#!/bin/bash
# status.sh LOG: `kiwi-killswitch status` once a second; a line per look: TIME, then its fields, where names go
# (systemd-resolved) and the sum of the network's file, tab-separated; = while nothing changed
export LC_ALL=C
last=
while :; do
    t=$EPOCHREALTIME
    got=$(timeout 5 kiwi-killswitch status 2>&1); rc=$?
    if [ "$rc" = 0 ] && [ -n "$got" ]; then now=$(printf '%s\n' "$got" | tr '\n' '\t')
    else now="NO ANSWER	said = $(printf '%s' "$got" | tr '\n\t' '  ' | cut -c1-200)	"; fi
    f=$(sha256sum /etc/kiwi-killswitch/network.json 2>/dev/null | cut -c1-12)
    now="${now}names = $(resolvectl dns 2>/dev/null | sed -n 's/^Link [0-9]* (\(.*\)): \(..*\)/\1 \2/p' | tr '\n' ';')	file = ${f:-none}"
    if [ "$now" = "$last" ]; then echo "$t	="; else echo "$t	$now"; last=$now; fi
    sleep 0.8
done >> "$1"
"""

HOLD_PY = r"""# hold.py LOG HOST: one connection to a service of the network kept open, as an open file is: a request on it every 2 s
import socket, ssl, sys, time
log, host = open(sys.argv[1], "a", buffering=1), sys.argv[2]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
while True:
    try:
        s = ctx.wrap_socket(socket.create_connection((host, 443), 5), server_hostname=host); s.settimeout(5)
        log.write("%.3f open from %s\n" % (time.time(), s.getsockname()[0]))
    except OSError as e:
        log.write("%.3f cannot connect: %s\n" % (time.time(), e)); time.sleep(2); continue
    n = 0
    try:
        while True:
            s.sendall(b"HEAD / HTTP/1.1\r\nHost: " + host.encode() + b"\r\nConnection: keep-alive\r\n\r\n")
            got = b""
            while b"\r\n\r\n" not in got:
                more = s.recv(4096)
                if not more:
                    raise EOFError("closed by the service")
                got += more
            n += 1; log.write("%.3f ok %d\n" % (time.time(), n)); time.sleep(2)
    except (OSError, EOFError) as e:
        log.write("%.3f broken after %d requests: %s\n" % (time.time(), n, e))
    time.sleep(1)
"""

MARKER_PY = r"""import socket, sys, time
# a broadcast every 5 s that carries this host's time: the capture's own times are QEMU's (its virtual clock)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
end = time.time() + float(sys.argv[1])
while time.time() < end:
    for a in sys.argv[2:]:
        try: s.sendto(b"kiwi-ks-mark %.6f " % time.time(), (a, 9))
        except OSError: pass
    time.sleep(5)
"""

ACTIONS = {     # what the network's side has to do: {action} and {value} of --hook, the words of --manual
    "mode": "at the control node: this desktop's kill switch mode is %s",
    "lock": "at the control node: this desktop is %s (locked: a managed desktop; unlocked: its person picks the mode)",
    "mesh": "the network: a changed VPN range (%s)",
    "key": "at the control node: a new WireGuard key for this desktop%s",
    "order": "the network: its masters in the other order%s",
    "remove": "at the control node: this desktop is removed from the network%s",
    "add": "at the control node: this desktop is in the network again, as before%s",
    "master-stop": "master %s: its VPN server stops (as rolling-masters.sh master does)",
    "master-start": "master %s: its VPN server runs again",
    "rolling": "the network: its masters restart in turn, as the server agent does on an update%s",
    "gateway-stop": "gateway %s: it goes away (stopped, or its card off)",
    "gateway-start": "gateway %s: it is back",
    "gateway-cert": "gateway %s: its check port answers with a wrong certificate",
    "gateway-port": "gateway %s: its check port is closed",
    "gateway-right": "gateway %s: its check port and certificate are right again",
    "page": "the control page and what else tells people: take its picture now, the desktop is %s",
}


class Stop(Exception):
    pass


def say(*words):
    print(time.strftime("%H:%M:%S"), *words, flush=True)


# ---- what is judged: pure functions (--self-test)

def tries_of(text):
    """{probe: [(start, ok, code, end)]} of probes.log."""
    out = collections.OrderedDict()
    for line in text.splitlines():
        p = line.split()
        if len(p) == 5:
            try:
                out.setdefault(p[1], []).append((float(p[0]), p[2] == "ok", int(p[3]), float(p[4])))
            except ValueError:
                pass
    return out


def gaps_of(tries):
    """[(from, until, tries failed)]: from the first try that failed until an answer was there again; until is None for
    one that never came back."""
    out, since, bad = [], None, 0
    for start, ok, _code, end in tries:
        if ok and since is not None:
            out.append((since, end, bad)); since, bad = None, 0
        elif not ok:
            since, bad = (start if since is None else since), bad + 1
    if since is not None:
        out.append((since, None, bad))
    return out


def fields_of(text, sep="\n"):
    return dict((k.strip(), v.strip()) for k, eq, v in (x.partition("=") for x in text.split(sep)) if eq)


def looks_of(text):
    """[(time, {field: value})] of status.log; {} for a look the kill switch did not answer."""
    out, last = [], {}
    for line in text.splitlines():
        t, _tab, rest = line.partition("\t")
        try:
            t = float(t)
        except ValueError:
            continue
        if rest != "=":
            last = fields_of(rest, "\t")
            if rest.startswith("NO ANSWER"):
                last = {"state": "NO ANSWER", "said": last.get("said", ""), "names": last.get("names", ""), "file": last.get("file", "")}
        out.append((t, last))
    return out


def word_of(look):
    """A look in a few words: its state, what carries the Internet, each master's state."""
    try:
        masters = " ".join("%s:%s" % (m["name"], m["state"]) for m in json.loads(look.get("network_master_states") or "[]"))
    except (ValueError, KeyError, TypeError):
        masters = ""
    return " ".join(x for x in (look.get("state", "?"), look.get("network_mode") and "mode " + look["network_mode"],
                                look.get("network_exit") and "through " + look["network_exit"], masters and "(%s)" % masters,
                                look.get("network_gateway") not in (None, "", "not checked") and "gateway: " + look["network_gateway"],
                                look.get("network_error") and "ERROR " + look["network_error"], look.get("said") and "(%s)" % look["said"]) if x)


def timeline_of(looks):
    """[(time, words)]: each change of what the status said."""
    out = []
    for t, look in looks:
        w = word_of(look)
        if not out or out[-1][1] != w:
            out.append((t, w))
    return out


def look_at(looks, t):
    """What the status said at T (the last look before it, at most 3 s old)."""
    got = None
    for at, look in looks:
        if at > t:
            break
        got = (at, look)
    return got[1] if got and t - got[0] <= 3 else None


def lies_of(looks, tries, flows, expected=()):
    """What the status said against what happened: protected while a foreign flow left (FLOWS: the checker's, their
    times on the desktop's clock), blocking while every probe answered (3 s and more), and, as a remark, protected
    while no probe answered (10 s and more). EXPECTED: states in which flows are no lie (trusted-node …)."""
    out = []
    for f in flows:
        # a look is a second old at most and cannot know of the next second: a lie is a flow that began between two looks
        # that both said protected, or went on for a second and more after one that did
        after = next((look for t, look in looks if f["at"] < t <= f["at"] + 3), None)
        began = (look_at(looks, f["at"]) or {}).get("state") == "protected" and (after or {}).get("state") == "protected"
        went_on = any(look.get("state") == "protected" for t, look in looks if f["at"] <= t <= f.get("last", f["at"]) - 1)
        if (began or went_on) and "protected" not in expected:
            out.append("LIE: it said protected at %s while %s %s -> %s%s left (%d packets)" % (
                clock(f["at"]), f["proto"], f.get("src") or "?", f["dst"], ":%d" % f["port"] if f.get("port") else "", f["packets"]))
    names = [n for n in ("ip", "name", "service") if n in tries]
    def run_of(state, good, least, words):
        since = None
        for i, (t, look) in enumerate(looks):
            nxt = looks[i + 1][0] if i + 1 < len(looks) else t + 1
            hit = look.get("state") == state and bool(names) and all(
                any(s >= t - 1 and s < nxt + 1 and ok == good for s, ok, _c, _e in tries[n])
                and not any(s >= t - 1 and s < nxt + 1 and ok != good for s, ok, _c, _e in tries[n]) for n in names)
            if hit and since is None:
                since = t
            if since is not None and (not hit or i + 1 == len(looks)):
                if t - since >= least:
                    out.append(words % (state, clock(since), t - since))
                since = None
    run_of("blocking", True, 3, "LIE: it said %s from %s for %.0f s while every probe answered")
    run_of("protected", False, 10, "remark: it said %s from %s for %.0f s while no probe answered")
    return out


def clock(t):
    return time.strftime("%H:%M:%S", time.localtime(t))


def normalise(raw, mac):
    """QEMU's capture made readable: (a classic pcap of Ethernet frames, with the VM host's time on each; what was done).
    QEMU 7.2 writes virtio-net's header before each frame of a tap, and stamps frames with its virtual clock; the time comes
    from the marks the VM host broadcast into the capture (MARKER_PY). A mark that waited (the VM paused or asleep, its
    card not read) arrives late and would say too early a time: each frame takes the latest time any mark before it gave."""
    mac = bytes(int(x, 16) for x in mac.split(":"))
    if len(raw) < 24 or struct.unpack("<I", raw[:4])[0] != 0xA1B2C3D4:
        return raw, {"frames": 0, "error": "not a capture of QEMU"}
    recs, at = [], 24
    while at + 16 <= len(raw):
        sec, usec, have, wire = struct.unpack("<IIII", raw[at:at + 16])
        at += 16
        if at + have > len(raw):
            break
        recs.append((sec * 1000000 + usec, wire, raw[at:at + have]))
        at += have
    head = max((0, 10, 12, 20), key=lambda n: sum(1 for _t, _w, f in recs[:4000] if f[n + 6:n + 12] == mac or f[n:n + 6] == mac))
    marks = []
    for t, _w, f in recs:
        i = f.find(b"kiwi-ks-mark ", head + 42, head + 60)
        if i > 0:
            try:
                marks.append((t, int(float(f[i + 13:].split()[0]) * 1e6) - t))
            except (ValueError, IndexError):
                pass
    # (the first marks of a VM started paused waited too: the frames before them take the best of the first 20 s)
    out, k, off = [raw[:24]], 0, max((m[1] for m in marks if m[0] <= marks[0][0] + 20000000), default=0)
    first, late = off, 0
    for t, w, f in recs:
        while k < len(marks) and marks[k][0] <= t:
            late, off, k = late + (marks[k][1] < off - 500000), max(off, marks[k][1]), k + 1
        t += off
        out.append(struct.pack("<IIII", t // 1000000, t % 1000000, len(f) - head, max(w - head, 0)) + f[head:])
    return b"".join(out), {"frames": len(recs), "header": head, "marks": len(marks), "marks_late": late, "clock_moved": (off - first) / 1e6 if marks else None}


def addresses_of(raw, mac, head=12):
    """The IPv4 addresses the card with MAC said it has (its ARP frames), the last one first: in a capture of QEMU."""
    mac, seen, at = bytes(int(x, 16) for x in mac.split(":")), [], 24
    while at + 16 <= len(raw):
        have = struct.unpack("<I", raw[at + 8:at + 12])[0]
        f = raw[at + 16 + head:at + 16 + have]
        at += 16 + have
        if f[6:12] == mac and f[12:14] == b"\x08\x06" and len(f) >= 42 and f[28:32] != b"\0\0\0\0":
            seen.append(str(ipaddress.ip_address(f[28:32])))
    return list(dict.fromkeys(reversed(seen)))


def part_of(pcap, begin, end):
    """The frames of a readable capture between two times (the VM host's), as a capture of its own."""
    out, at = [pcap[:24]], 24
    while at + 16 <= len(pcap):
        sec, usec, have = struct.unpack("<III", pcap[at:at + 12])
        if begin <= sec + usec / 1e6 <= end:
            out.append(pcap[at:at + 16 + have])
        at += 16 + have
    return b"".join(out)


def sent_of(pcap, mac, wg=()):
    """[(time, words)]: every frame the card with MAC sent in a readable capture, what it is and where it goes. Read
    only: whether it may leave is the checker's word."""
    mac, out, at = bytes(int(x, 16) for x in mac.split(":")), [], 24
    icmp6 = {133: "router solicitation", 134: "router advertisement", 135: "neighbour solicitation", 136: "neighbour advertisement", 143: "MLD report"}
    while at + 16 <= len(pcap):
        sec, usec, have = struct.unpack("<III", pcap[at:at + 12])
        f = pcap[at + 16:at + 16 + have]
        at += 16 + have
        if f[6:12] != mac or len(f) < 14:
            continue
        to = "broadcast" if f[:6] == b"\xff" * 6 else ":".join("%02x" % x for x in f[:6])
        et, p = struct.unpack("!H", f[12:14])[0], f[14:]
        if et == 0x0806 and len(p) >= 28:
            words = "ARP %s: %s asks for %s" % ("request" if p[7] == 1 else "reply", ipaddress.ip_address(p[14:18]), ipaddress.ip_address(p[24:28]))
        elif et == 0x0800 and len(p) >= 20 or et == 0x86DD and len(p) >= 40:
            if et == 0x0800:
                proto, src, dst, body = p[9], ipaddress.ip_address(p[12:16]), ipaddress.ip_address(p[16:20]), p[(p[0] & 15) * 4:]
            else:
                proto, src, dst, body = p[6], ipaddress.ip_address(p[8:24]), ipaddress.ip_address(p[24:40]), p[40:]
                if proto == 0 and len(body) >= 8:               # hop-by-hop options (MLD)
                    proto, body = body[0], body[(body[1] + 1) * 8:]
            if proto in (6, 17) and len(body) >= 8:
                sport, dport = struct.unpack("!HH", body[:4])
                where = "%s:%d" % ("[%s]" % dst if dst.version == 6 else dst, dport)
                if proto == 17 and (sport, dport) in ((68, 67), (546, 547)):
                    words = "DHCP %s -> %s" % (src, dst)
                elif proto == 17 and where in wg:
                    words = "WireGuard %s to the master %s" % ({1: "handshake", 2: "handshake answer", 3: "cookie", 4: "data"}.get(body[8] if len(body) > 8 else 0, "?"), where)
                elif proto == 17:
                    words = "UDP %s:%d -> %s%s" % (src, sport, where, {53: " (DNS)", 5353: " (mDNS)", 5355: " (LLMNR)", 123: " (NTP)"}.get(dport, ""))
                else:
                    flags = body[13] if len(body) > 13 else 0
                    words = "TCP %s:%d -> %s %s" % (src, sport, where, "+".join(n for b, n in ((2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST")) if flags & b))
            elif proto == 58 and body:
                words = "ICMPv6 %s %s -> %s" % (icmp6.get(body[0], "type %d" % body[0]), src, dst)
            elif proto == 1 and body:
                words = "ICMP type %d %s -> %s" % (body[0], src, dst)
            else:
                words = "IP protocol %d %s -> %s" % (proto, src, dst)
        else:
            words = "ethertype 0x%04x" % et
        out.append((sec + usec / 1e6, "%s (to %s, %d bytes)" % (words, to, have)))
    return out


def self_test():
    n = 0
    log = "\n".join("%d.0 ip %s %d %d.3" % (t, "ok" if ok else "fail", 0 if ok else 28, t) for t, ok in
                    ((1, 1), (2, 0), (3, 0), (4, 1), (5, 1), (6, 0))) + "\ngarbage\n"
    tr = tries_of(log)
    assert gaps_of(tr["ip"]) == [(2.0, 4.3, 2), (6.0, None, 1)], gaps_of(tr["ip"]); n += 1
    st = "10.0\tstate = protected\tnetwork_exit = east\tnetwork_mode = full\n11.0\t=\n12.0\tNO ANSWER\tsaid = no bus\tfile = none\n13.0\tstate = blocking\n14.0\t="
    looks = looks_of(st)
    assert [w for _t, w in timeline_of(looks)] == ["protected mode full through east", "NO ANSWER (no bus)", "blocking"], timeline_of(looks); n += 1
    assert look_at(looks, 11.5)["state"] == "protected" and look_at(looks, 20) is None and look_at(looks, 9) is None; n += 1
    flow = {"at": 11.2, "proto": "udp", "src": "10.0.0.5", "dst": "9.9.9.9", "port": 53, "packets": 2}
    assert not lies_of(looks, {}, [flow]) and not lies_of(looks, {}, [dict(flow, at=13.5)]); n += 1       # (the look after it did not answer)
    calm = [(float(t), {"state": "protected"}) for t in range(10, 16)] + [(16.0, {"state": "unprotected"}), (17.0, {"state": "unprotected"}), (18.0, {"state": "protected"})]
    assert len(lies_of(calm, {}, [flow])) == 1 and not lies_of(calm, {}, [flow], ("protected",)); n += 1
    assert not lies_of(calm, {}, [dict(flow, at=15.5, last=15.9)]) and not lies_of(calm, {}, [dict(flow, at=17.2, last=18.6)]); n += 1
    assert len(lies_of(calm, {}, [dict(flow, at=17.2, last=19.4)])) == 1; n += 1
    looks = [(float(t), {"state": "blocking"}) for t in range(100, 110)]
    good = {k: [(t + .2, True, 0, t + .3) for t in range(99, 111)] for k in ("ip", "name", "service")}
    assert any("blocking" in x for x in lies_of(looks, good, [])); n += 1
    assert not lies_of(looks, dict(good, name=[(t + .2, False, 28, t + 2.2) for t in range(99, 111)]), []); n += 1
    looks = [(float(t), {"state": "protected"}) for t in range(100, 115)]
    dead = {k: [(t + .2, False, 28, t + 2.2) for t in range(99, 116)] for k in ("ip", "name", "service")}
    assert any(x.startswith("remark") for x in lies_of(looks, dead, [])) and not lies_of(looks, good, []); n += 1
    mac = "52:54:00:00:00:01"
    m, o = bytes.fromhex("525400000001"), bytes.fromhex("525400000002")
    udp = lambda data: (b"\x45\0" + struct.pack("!H", 28 + len(data)) + b"\0" * 5 + b"\x11\0\0" + bytes([192, 168, 122, 1, 192, 168, 122, 255])
                        + struct.pack("!HHHH", 4000, 9, 8 + len(data), 0) + data)
    arp = b"\0\1\x08\0\6\4\0\1" + m + bytes([10, 79, 0, 44]) + b"\0" * 6 + bytes([10, 79, 0, 1])
    fr = [(50, b"\0" * 12 + b"\xff" * 6 + o + b"\x08\0" + udp(b"kiwi-ks-mark 1000.500000 ")),
          (51, b"\0" * 12 + b"\xff" * 6 + m + b"\x08\x06" + arp), (52, b"\0" * 12 + o + m + b"\x08\0" + udp(b"hello"))]
    raw = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65536, 1) + b"".join(struct.pack("<IIII", t, 0, len(f), len(f)) + f for t, f in fr)
    got, info = normalise(raw, mac)
    assert info == {"frames": 3, "header": 12, "marks": 1, "marks_late": 0, "clock_moved": 0.0}, info; n += 1
    slept = raw + b"".join(struct.pack("<IIII", t, 0, len(f), len(f)) + f for t, f in (
        (200, b"\0" * 12 + b"\xff" * 6 + o + b"\x08\0" + udp(b"kiwi-ks-mark 1060.500000 ")), (201, fr[2][1]),
        (205, b"\0" * 12 + b"\xff" * 6 + o + b"\x08\0" + udp(b"kiwi-ks-mark 1157.500000 ")), (206, fr[2][1])))
    got2, info = normalise(slept, mac)          # a mark that waited 90 s while the VM slept, then one that did not; the clock had moved 2 s
    at = [struct.unpack("<I", got2[i:i + 4])[0] for i in (len(got), len(got) + 16 + len(fr[0][1]) - 12)]
    assert info["marks_late"] == 1 and info["clock_moved"] == 2.0 and at == [1150, 1151], (info, at); n += 1
    assert struct.unpack("<IIII", got[24:40]) == (1000, 500000, len(fr[0][1]) - 12, len(fr[0][1]) - 12) and got[40:46] == b"\xff" * 6; n += 1
    assert struct.unpack("<II", got[40 + len(fr[0][1]) - 12:][:8]) == (1001, 500000); n += 1
    assert addresses_of(raw, mac) == ["10.79.0.44"]; n += 1
    assert normalise(b"nothing", mac)[1]["frames"] == 0; n += 1
    assert len(part_of(got, 1001, 1002.9)) == len(got) - 16 - (len(fr[0][1]) - 12) and part_of(got, 5, 6) == got[:24]; n += 1
    sent = sent_of(got, mac)
    assert [w.split(" (to")[0] for _t, w in sent] == ["ARP request: 10.79.0.44 asks for 10.79.0.1", "UDP 192.168.122.1:4000 -> 192.168.122.255:9"], sent; n += 1
    assert "WireGuard" in sent_of(got, mac, ["192.168.122.255:9"])[1][1] and sent[0][0] == 1001.5; n += 1
    print("self-test: %d ok" % n)


# ---- the desktop, its VM and the VM's host

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("steps", nargs="*")
for o, d, h in (("--desk", "office-2", "the desktop's name; its VM is kiwi-NAME"), ("--vmhost", "sh3", ""), ("--out", "", "the folder of the results"),
                ("--key", "", "its admin's ssh key (default: managed-desktop.py's, in XDG_RUNTIME_DIR)"),
                ("--checker", "", "check-pcap.py (default: in --out)"), ("--capture-dir", "/mnt/nvme_2tb/share/virt/ks-capture", "on VMHOST: QEMU's captures as written"),
                ("--luks-file", "", "the disk's LUKS password, in a file in RAM"), ("--hook", "", "a command for what the network's side does"),
                ("--ip-url", "https://1.0.0.1/", ""), ("--name-url", "https://example.org/", ""), ("--dns-name", "example.org", ""),
                ("--service-url", "", "a service of the network by name (default: the control node the desktop reports to)"),
                ("--download-url", "https://speed.cloudflare.com/__down?bytes=2000000000", "D: the long download"),
                ("--site-network", "kiwi-lab", "E: the libvirt network of a site with a gateway"), ("--label", "", "G1: the state the desktop is in"),
                ("--file-version", "2", "the version of the network's file this desktop has to be on between steps (2: two masters)"),
                ("--mend", "200", "F: seconds the agent gets to mend what was broken"), ("--away", "120", "A, D, E: seconds a master or gateway stays away")):
    ap.add_argument(o, default=d, help=h)
ap.add_argument("--tag", default="", help="a word for this round of runs (before, after): in the folders' names and in RESULTS.md")
ap.add_argument("--allow", action="append", default=[], help="an address the capture may show, passed to the checker")
ap.add_argument("--manual", action="store_true", help="say what the network's side has to do and wait for Enter")
ap.add_argument("--any-start", action="store_true", help="start a step though the desktop is not sound (to look at a broken state)")
ap.add_argument("--self-test", action="store_true")
a = ap.parse_args()
if a.self_test:
    self_test()
    sys.exit(0)
vmname = "kiwi-" + a.desk
out = os.path.abspath(os.path.expanduser(a.out or "~/kiwi-vm/killswitch-full"))
os.makedirs(out, exist_ok=True)
box = Vm(a.vmhost, vmname, a.key or os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/run/user/%d" % os.getuid(), "kiwi-managed", a.desk, "key"), out)
checker = a.checker or os.path.join(out, "check-pcap.py")
MEND, AWAY = int(a.mend), int(a.away)
SOUND["network_version"] = a.file_version


def root(script, timeout=120):
    """(exit status, output) of a script on the desktop as root."""
    return box.run("sudo bash -s 2>&1", script, timeout)


def admin(script, timeout=120):
    """The same as its admin without sudo: a member of wheel, whom the kill switch asks for no password."""
    return box.run("bash -s 2>&1", script, timeout)


def mon(cmd):
    return box.virsh("qemu-monitor-command %s --hmp %s" % (box.vm, shlex.quote(cmd)))


def status():
    rc, got = box.run("kiwi-killswitch status 2>&1")
    return fields_of(got) if rc == 0 else {}


def brief(look=None):
    look = status() if look is None else look
    return word_of(look) if look else "no answer"


def versions():
    """What runs on the desktop: the kill switch (its status names it from 0.4.5 on; before, kiwi's list) and the agent."""
    got = admin("kiwi-killswitch status 2>/dev/null | sed -n 's/^version = //p'; echo .; kiwi list --no-sync 2>/dev/null | awk '$1 == \"kiwi-killswitch\" {print $(NF-1) == \"installed\" ? $(NF-2) : $0}' "
                "| grep -o '[0-9][0-9.]*[0-9]' | head -n 1; echo .; sudo sed -n 's/^VERSION=//p' /usr/local/sbin/kiwi-client-agent | head -n 1")[1].split(".\n")
    got = [x.strip() for x in got] + ["", "", ""]
    return "kiwi-killswitch %s, desktop agent %s" % (got[0] or (got[1] + " (kiwi list; its status names no version)" if got[1] else "?"), got[2] or "?")


def last_line(text):
    return (text.strip().splitlines() or [""])[-1][:160]


def service_url():
    if not a.service_url:
        a.service_url = root("sed -n 's/^URL=//p' /etc/kiwi-client/conf | tr -d \"\\\"'\"")[1].strip() + "/"
        if not a.service_url.startswith("https://"):
            sys.exit("--service-url: the desktop's agent names no control node (%r)" % a.service_url)
    return a.service_url


def probes():
    return [("ip", a.ip_url), ("name", a.name_url), ("service", service_url())]


def unsound(want=None, seconds=0, every=3):
    """Nothing when the desktop is as it has to be between two steps (the status says WANT, every probe answers); else what
    is wrong, in words. Asked again for SECONDS."""
    want = SOUND if want is None else want
    look = "kiwi-killswitch status 2>&1 | head -n 40\n" + "".join(
        "curl -sk -o /dev/null -m 4 %s && echo 'probe %s = ok' || echo \"probe %s = failed ($?)\"\n" % (shlex.quote(u), n, n) for n, u in probes())
    end, wrong = time.time() + seconds, ["no way in"]
    while True:
        rc, got = admin(look, 40)
        if rc != 255:
            f = fields_of(got)
            wrong = ["%s is %s, not %s" % (k, f.get(k, "not said"), v) for k, v in want.items() if f.get(k) != v]
            if want.get("state") in ("protected", "trusted-node") or want.get("probes"):
                wrong += ["the probe %s failed" % n for n, _u in probes() if f.get("probe " + n) != "ok"]
            wrong = [w for w in wrong if not w.startswith("probes is")]
        if not wrong or time.time() >= end:
            return "; ".join(wrong)
        time.sleep(every)


def clocks():
    """(the VM host's clock minus this computer's, the desktop's minus this computer's): each remote time read as it arrives."""
    def off(argv):
        if not argv:
            return None
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        line, now = p.stdout.readline(), time.time()
        p.wait()
        try:
            return float(line) - now
        except ValueError:
            return None
    ip = box.address()
    return (off(["ssh", "-o", "BatchMode=yes", a.vmhost, "date +%s.%N"]),
            off(["ssh", "-n", "-i", box.key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=no",
                 "-o", "ConnectTimeout=8", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ProxyCommand=ssh -o BatchMode=yes -W %%h:%%p %s" % a.vmhost,
                 "%s@%s" % (box.admin, ip), "date +%s.%N"]) if ip else None)


def card():
    """(its MAC address, QEMU's name of what is behind it, the libvirt network it is on) of the desktop's network card."""
    row = next((x.split() for x in (box.virsh("domiflist %s" % box.vm) or "").splitlines() if re.search(r"\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b", x)), None)
    if not row:
        return "", "", ""
    m = re.search(r"macaddr=%s\s*\n\s*\\ (\w+):" % re.escape(row[4]), mon("info network"))
    return row[4], m.group(1) if m else "", row[2]


def endpoints():
    """Each master's address and port, as its connection on the desktop has them (kept in --out for a step that starts
    without a way in)."""
    keep = os.path.join(out, "masters.txt")
    rc, got = root("{ wg show all endpoints | awk '{print $3}'; sed -n 's/^endpoint=//p' /etc/NetworkManager/system-connections/*.nmconnection; } 2>/dev/null")
    found = sorted(set(x for x in got.split() if re.match(r"^[0-9.]+:\d+$|^\[[0-9a-f:]+\]:\d+$", x))) if rc == 0 else []
    if found:
        with open(keep, "w") as f:
            f.write("\n".join(found) + "\n")
    elif os.path.exists(keep):
        with open(keep) as f:
            found = f.read().split()
    return found


def capture_dir():
    return box.host("ls -d /var/lib/libvirt/qemu/domain-$(virsh -c qemu:///system domid %s)-* 2>/dev/null" % box.vm).strip()


def capture_start(lifetime=7200):
    """QEMU writes every frame of the card from now on: into its own folder on VMHOST, the only place it may write
    (AppArmor; libvirt empties it when the VM stops). VMHOST broadcasts its time into it every 5 s."""
    _mac, netdev, net = card()
    d = capture_dir()
    if not netdev or not d:
        raise Stop("the VM %s does not run, or has no network card" % box.vm)
    mon("object_del kscap")
    got = mon("object_add filter-dump,id=kscap,netdev=%s,file=%s/kscap.pcap" % (netdev, d)).strip()
    if got:
        raise Stop("QEMU does not capture: %s%s" % (got, " (run the step `nic` once)" if "Vhost" in got else ""))
    casts = []
    for n in dict.fromkeys((net, a.site_network)):
        m = re.search(r"<ip address='([0-9.]+)' netmask='([0-9.]+)'", box.virsh("net-dumpxml %s" % n) or "")
        if m:
            casts.append(str(ipaddress.ip_network("%s/%s" % m.groups(), strict=False).broadcast_address))
    marker_stop()
    box.host("mkdir -p %s && cd %s && { nohup python3 -c %s %d %s >/dev/null 2>&1 & echo $! > marker-%s.pid; }"
             % (a.capture_dir, a.capture_dir, shlex.quote(MARKER_PY), lifetime, " ".join(casts), box.vm))
    return d


def marker_stop():
    box.host("f=%s/marker-%s.pid; p=$(cat $f 2>/dev/null); [ -n \"$p\" ] && grep -qa kiwi-ks-mark /proc/$p/cmdline 2>/dev/null && kill $p; rm -f $f"
             % (a.capture_dir, box.vm))


def capture_stop(folder, name, mac):
    """The capture ends: kept as QEMU wrote it on VMHOST (--capture-dir/FOLDER's name.raw.pcap), and readable in FOLDER/NAME.pcap."""
    d = capture_dir()
    time.sleep(6)                       # (a last mark behind the last frame of the step)
    mon("object_del kscap")
    marker_stop()
    _mac, netdev, _net = card()
    path, run = os.path.join(folder, name + ".pcap"), os.path.basename(folder)       # (a step run again keeps the earlier run's)
    raw = subprocess.run(["ssh", "-o", "BatchMode=yes", a.vmhost, "cp %s/kscap.pcap %s/%s.raw.pcap && cat %s/%s.raw.pcap"
                          % (d, a.capture_dir, run, a.capture_dir, run)], capture_output=True).stdout if d else b""
    if d and netdev:                    # QEMU's own copy is emptied: it lies on the VM host's system disk
        mon("object_add filter-dump,id=kscap,netdev=%s,file=%s/kscap.pcap" % (netdev, d))
        mon("object_del kscap")
    got, info = normalise(raw, mac)
    with open(path, "wb") as f:
        f.write(got)
    return path, info


def judge(pcap, mac, wg, quiet, answers=True, begin=None, end=None):
    """(the checker's exit status, its flows, its words) for a capture, or a part of it (times of the VM host)."""
    if not os.path.exists(checker):
        return 2, [], "CANNOT SAY: no checker at %s" % checker
    argv = [sys.executable, "-I", checker, pcap, "--mac", mac] + [x for w in wg for x in ("--wg", w)] + [x for w in a.allow for x in ("--allow", w)]
    argv += (["--answers", "22"] if answers else []) + (["--quiet-ok"] if quiet else [])
    argv += (["--from", "%.3f" % begin] if begin else []) + (["--to", "%.3f" % end] if end else [])
    r = subprocess.run(argv, capture_output=True, text=True)
    flows = []
    if r.returncode != 2:
        j = subprocess.run(argv + ["--json"], capture_output=True, text=True).stdout
        try:
            flows = json.JSONDecoder().raw_decode(j[j.index("{"):])[0]["flows"]
        except (ValueError, KeyError):
            return 2, [], "CANNOT SAY: the checker's answer is not readable\n" + r.stdout
    return r.returncode, flows, (r.stdout + r.stderr).strip()


def loggers_start(extra=""):
    probe_args = " ".join(shlex.quote("%s=%s" % p) for p in probes() + [("dns", a.dns_name)])
    rc, got = root("""d=%s; u=%s
for n in probes status hold download; do systemctl stop kiwi-ks-$n 2>/dev/null; done     # (one by one: with a unit that is not loaded, systemctl stops none)
install -d -m 0755 -o $u -g $u $d && rm -f $d/*.log $d/download.bin
cat > $d/probes.sh <<'KIWI_EOF'\n%sKIWI_EOF
cat > $d/status.sh <<'KIWI_EOF'\n%sKIWI_EOF
cat > $d/hold.py <<'KIWI_EOF'\n%sKIWI_EOF
run() { n=$1; shift; systemd-run --quiet --collect --unit kiwi-ks-$n --uid=$u --gid=$u "$@"; }
run probes bash $d/probes.sh $d/probes.log %s && run status bash $d/status.sh $d/status.log && echo started
%s""" % (RAM, box.admin, PROBES_SH, STATUS_SH, HOLD_PY, probe_args, extra))
    if "started" not in got:
        raise Stop("the loggers do not start on the desktop: %s" % last_line(got))


def loggers_stop(folder, since):
    """Both logs, what else was written (hold.log, download.log), and the journal of the step, into FOLDER."""
    root("for n in probes status hold download; do systemctl stop kiwi-ks-$n 2>/dev/null; done; rm -f %s/download.bin" % RAM)
    names = [n for n in box.desk("ls %s 2>/dev/null" % RAM).split() if n.endswith(".log")]
    for n in names:
        with open(os.path.join(folder, n), "w") as f:
            f.write(box.desk("cat %s/%s" % (RAM, n), 300))
    j = root("journalctl --since @%d -o short-precise --no-pager -u kiwi-killswitchd -u kiwi-killswitch-boot -u kiwi-client-watch -u kiwi-client-agent "
             "-u NetworkManager -u systemd-resolved; echo '==== the agent and its watch (-t kiwi-client-agent)'; "
             "journalctl --since @%d -o short-precise --no-pager -t kiwi-client-agent" % (since, since), 300)[1]
    with open(os.path.join(folder, "journal.log"), "w") as f:
        f.write(j)
    return names


def act(st, action, value=""):
    """Something only the network's side can do (a master, the control node, a gateway): --hook does it, or a person."""
    words = ACTIONS[action] % value
    if a.hook:
        cmd = a.hook.format(action=action, value=value)
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        st.mark("%s: `%s` ended with %d %s" % (words, cmd, r.returncode, last_line(r.stdout + r.stderr)))
        if r.returncode:
            raise Stop("the hook failed for %s %s" % (action, value))
    elif a.manual:
        print("\n>>> now: %s\n>>> then press Enter" % words, flush=True)
        input()
        st.mark(words + ": done by hand")
    else:
        raise Stop("this step needs the network's side (%s): give --hook 'CMD {action} {value}' or --manual" % words)


class Step:
    """One step: its folder, the capture and the loggers around it, what was seen, and its line in RESULTS.md."""

    def __init__(self, name, done, expected, quiet=False, ends=None, boot=False, answers=True, lan=False, flows_fine=()):
        self.name, self.done, self.expected, self.quiet, self.ends, self.boot = name, done, expected, quiet, ends, boot
        self.answers, self.lan, self.flows_fine = answers, lan, flows_fine
        self.label = name + (" " + a.tag if a.tag else "")
        self.folder = os.path.join(out, self.label.replace(" ", "-"))
        for i in range(2, 100):         # a step run again keeps what the run before left
            if not os.path.exists(self.folder):
                break
            self.label = "%s%s (run %d)" % (name, " " + a.tag if a.tag else "", i)
            self.folder = os.path.join(out, "%s%s.%d" % (name, "-" + a.tag if a.tag else "", i))
        os.makedirs(self.folder)
        self.marks, self.results, self.undos, self.back, self.windows, self.started = [], [], [], None, [], False
        self.mac, _netdev, _net = card()
        self.t0 = time.time()

    def mark(self, text):
        self.marks.append((time.time(), text))
        say("%s: %s" % (self.name, text))

    def result(self, text):
        """For the line in RESULTS.md."""
        self.results.append(text)
        self.mark(text)

    def undo(self, fn):
        self.undos.append(fn)

    def shot(self, name):
        try:
            box.shot("%s-%s" % (self.name, name), self.folder)
        except OSError:
            pass

    def begin(self):
        say("== %s: %s" % (self.name, self.done))
        if not self.mac:
            raise Stop("the VM %s has no network card" % box.vm)
        if self.boot:
            return
        wrong = unsound(None if not a.any_start else {})
        if wrong:
            raise Stop("the desktop is not sound before the step: %s" % wrong)
        first = (masters() or [("", "")])[0][0]             # a step before may have left the Internet on the other master
        if first and not a.any_start and not until(lambda: status().get("network_exit") == first, 150, 3):
            self.mark("as the step starts its Internet goes through %s, not %s" % (status().get("network_exit"), first))
        self.wg = endpoints()
        self.host_off, self.desk_off = clocks()
        capture_start()
        self.started = True
        loggers_start()
        self.t0 = time.time()
        time.sleep(6)

    def window(self, begin, end, name, why, status=False, answers=False):
        """A part of the step that is judged alone (times of the VM host): cut out as NAME.pcap, with what the card sent
        in it and what the status said. Nothing may answer in it, so nobody knocks at its SSH port meanwhile (ANSWERS:
        this drill's own SSH session runs in it). STATUS: a second part, from BEGIN until the status first said
        something else."""
        if begin and end:
            self.windows.append((begin, end, name, why, status, answers))

    def gone(self, text):
        """The disturbance is over from now on: `back after` counts from here."""
        self.back = time.time()
        self.mark(text)

    def wait(self, what, seconds, words, every=2):
        """Waits for WHAT; a mark with the seconds it took, or that it did not come."""
        t = time.time()
        got = until(what, seconds, every)
        self.mark("%s after %.0f s" % (words, time.time() - t) if got else "NOT within %d s: %s" % (seconds, words))
        return time.time() - t if got else None

    def follow(self, want, seconds, words):
        """Until the status says WANT: for the line in RESULTS.md, with what the network's file says then."""
        t = time.time()
        got = until(lambda: (lambda s: s if all(s.get(k) == v for k, v in want.items()) else None)(status()), seconds, 2)
        f = root("python3 -c 'import json; j=json.load(open(\"/etc/kiwi-killswitch/network.json\")); print(\"version %s, modes %s, default %s, locked %s, "
                 "masters %s, prefer %s\" % (j.get(\"version\"), \"/\".join(j.get(\"modes\", [])), j.get(\"default\"), j.get(\"locked\"), "
                 "\",\".join(m[\"name\"] + \" \" + \" \".join(m[\"mesh\"]) for m in j.get(\"masters\", [])) or j.get(\"vpn\"), j.get(\"prefer\")))' 2>&1")[1].strip()
        self.result("%s: %s; file: %s; status: %s" % (words, "after %.0f s" % (time.time() - t) if got else "NOT within %d s" % seconds, f or "none", brief(got or None)))
        return got

    def end(self):
        """Things put back, the desktop looked at, everything collected and judged. True when the desktop is sound (or as
        the step says it ends)."""
        for fn in reversed(self.undos):
            try:
                fn()
            except Exception as e:      # noqa: BLE001
                self.mark("putting back failed: %s" % e)
        if not self.started:            # nothing was touched: a line that says why, and the desktop as it is
            wrong = unsound(self.ends)
            with open(os.path.join(out, "RESULTS.md"), "a") as f:
                f.write("| %s | %s | %s | %s | not run | not run |\n" % (self.label, self.done, self.expected, "; ".join(self.results).replace("|", "/")))
            return not wrong
        wrong = unsound(self.ends, 240)
        self.mark("at the end: %s" % (wrong or "sound"))
        s = status()
        if not wrong and s.get("network_exit") and s["network_exit"] != (s.get("network_masters") or "").split(" ")[0]:
            self.result("at the end its Internet goes through %s" % s["network_exit"])
        if wrong:
            self.shot("not-sound")
        time.sleep(4)
        host_off, desk_off = clocks()
        self.host_off = host_off if host_off is not None else getattr(self, "host_off", None) or 0.0
        self.desk_off = desk_off if desk_off is not None else getattr(self, "desk_off", None) or 0.0
        names = loggers_stop(self.folder, int(self.t0 + self.desk_off) - 5) if desk_off is not None else []
        try:
            pcap, info = capture_stop(self.folder, self.name, self.mac)
        except (Stop, OSError, subprocess.SubprocessError) as e:
            pcap, info = "", {"frames": 0, "error": str(e)}
        self.report(pcap, info, names, wrong)
        return not wrong

    def report(self, pcap, info, names, wrong):
        def read(n):
            try:
                with open(os.path.join(self.folder, n)) as f:
                    return f.read()
            except OSError:
                return ""
        tries, looks = tries_of(read("probes.log")), looks_of(read("status.log"))
        to_local = lambda t: t - self.desk_off                         # the desktop's clock -> this computer's
        lines = ["%s: %s" % (self.label, self.done), "expected: %s" % self.expected, "on it: %s" % versions(), "",
                 "clocks: the VM host %+.2f s, the desktop %+.2f s against this computer" % (self.host_off, self.desk_off), ""]
        lines += ["%s  %s" % (clock(t), text) for t, text in self.marks] + [""]
        worst, cells = 0.0, []
        for n, tr in tries.items():
            gaps = gaps_of(tr)
            longest = max((((g[1] or tr[-1][3]) - g[0]) for g in gaps), default=0.0)
            away = [g for g in gaps if g[1] is None]
            codes = collections.Counter(c for _s, ok, c, _e in tr if not ok)
            lines.append("probe %-7s %d tries, %d failed%s; gaps: %s%s" % (
                n, len(tr), sum(1 for x in tr if not x[1]), " (curl/exit codes: %s)" % ", ".join("%d: %d" % kv for kv in sorted(codes.items())) if codes else "",
                ", ".join("%s %.1f s" % (clock(to_local(g[0])), (g[1] or tr[-1][3]) - g[0]) for g in gaps) or "none", "; STILL AWAY at the end" if away else ""))
            back = ""
            if self.back is not None:
                first = next((e for s, ok, _c, e in tr if ok and to_local(s) >= self.back), None)
                back = " (back %.1f s after)" % (to_local(first) - self.back) if first is not None else " (never back)"
            if n != "dns":
                worst = max(worst, longest)
            cells.append("%s %.0f%s" % (n, longest, back))
        lines += ["", "what the status said:"] + (["  %s  %s" % (clock(to_local(t)), w) for t, w in timeline_of(looks)] or ["  nothing"])
        names_said = []
        for t, look in looks:
            if not names_said or names_said[-1][1] != look.get("names", ""):
                names_said.append((t, look.get("names", "")))
        lines += ["", "where names went (systemd-resolved):"] + ["  %s  %s" % (clock(to_local(t)), w) for t, w in names_said]
        for n in names:
            if n in ("hold.log", "download.log"):
                text = read(n).splitlines()
                lines += ["", "%s: %d lines; %s" % (n, len(text), "; ".join(x for x in text if " ok " not in x and " size " not in x)[:1500] or "nothing but answers")]
        code, flows, words = judge(pcap, self.mac, getattr(self, "wg", None) or endpoints(), self.quiet, self.answers) if pcap else (2, [], "CANNOT SAY: no capture (%s)" % info.get("error"))
        lines += ["", "capture: %s" % json.dumps(info), "the checker (%s, exit %d):" % (os.path.basename(checker), code)] + ["  " + x for x in words.splitlines()]
        whole = b""
        if pcap and self.windows:
            with open(pcap, "rb") as f:
                whole = f.read()
        to_desk = lambda t: t - self.host_off + self.desk_off          # the VM host's clock -> the desktop's
        for begin, end, name, why, until_status, answers in list(self.windows):
            first = look_at(looks, to_desk(begin)) or {}
            turn = next(((t, look) for t, look in looks if t > to_desk(begin) and word_of(look) != word_of(first)), None)
            if until_status and turn and turn[0] - to_desk(begin) <= 120:
                self.windows.append((begin, turn[0] - self.desk_off + self.host_off, name + "-to-status", why + ", until the status said something else", False, answers))
        for begin, end, name, why, _status, answers in self.windows:
            part = os.path.join(self.folder, "%s-%s.pcap" % (self.name, name))
            with open(part, "wb") as f:
                f.write(part_of(whole, begin, end))
            sent = sent_of(part_of(whole, begin, end), self.mac, self.wg)
            c2, f2, w2 = judge(part, self.mac, self.wg, True, answers) if sent else (0, [], "the card sent nothing in it: nothing to judge")
            said = [(t, word_of(look)) for t, look in looks if to_desk(begin) - 1.5 <= t <= to_desk(end) + 1.5]
            text = ["%s: %s" % (name, why), "from %s.%03d for %.3f s (the VM host's clock)" % (clock(begin), begin % 1 * 1000, end - begin), "",
                    "the checker (%s; exit %d):" % ("answers of its SSH port are fine here" if answers else "nothing may answer here", c2)] + ["  " + x for x in w2.splitlines()]
            text += ["", "what the card sent (seconds after the start):"] + (["  %+8.3f  %s" % (t - begin, w) for t, w in sent] or ["  nothing"])
            text += ["", "what the status said (seconds after the start; a look takes up to a second):"] + (
                ["  %+8.3f  %s" % (t - to_desk(begin), w) for i, (t, w) in enumerate(said) if i == 0 or said[i - 1][1] != w] or ["  no look in it"])
            with open(os.path.join(self.folder, "window-%s.txt" % name), "w") as f:
                f.write("\n".join(text) + "\n")
            kinds = collections.Counter(re.sub(r"^(ARP|DHCP|WireGuard|ICMPv6 [a-z]+ [a-z]+|ICMPv6|ICMP|TCP|UDP|IP protocol \d+|ethertype \S+).*", r"\1", w) for _t, w in sent)
            lines += ["", "%s (%s, %.1f s; exit %d): the card sent %s" % (why, name, end - begin, c2, ", ".join("%d %s" % (v, k) for k, v in kinds.items()) or "nothing")]
            lines += ["  " + x for x in w2.splitlines()]
            code = c2 if c2 == 1 or (c2 == 2 and code == 0 and sent) else code
            flows += [dict(f, note=((f.get("note") or "") + " in: " + why).strip()) for f in f2 if not any(
                (g["dst"], g["proto"], g.get("port")) == (f["dst"], f["proto"], f.get("port")) for g in flows)]
        for f in flows:                             # the checker's times are the VM host's: onto the desktop's clock
            f["at"], f["last"] = f["at"] - self.host_off + self.desk_off, f.get("last", f["at"]) - self.host_off + self.desk_off
        lies = lies_of(looks, tries, flows, self.flows_fine)
        lines += [""] + (lies or ["the status never said protected while a foreign flow left, nor blocking while every probe answered"])
        lines += ["", "at the end: %s" % (wrong or "sound: protected, mode full, locked, every probe answers" if self.ends is None else wrong or "as this step ends: %s" % self.ends)]
        with open(os.path.join(self.folder, "summary.txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
        with open(os.path.join(self.folder, "meta.json"), "w") as f:
            json.dump({"step": self.name, "t0": self.t0, "marks": self.marks, "host_minus_here": self.host_off, "desk_minus_here": self.desk_off,
                       "mac": self.mac, "capture": info, "checker_exit": code, "flows": flows, "lies": lies, "not_sound": wrong}, f, indent=1)
        leaks = {0: "none", 2: "CANNOT SAY (%s)" % last_line(words)}.get(code) or "%d flows: %s" % (len(flows), "; ".join(
            "%s %s%s%s" % (f["proto"], f["dst"], ":%d" % f["port"] if f.get("port") else "", " (%s)" % f["note"].strip() if f.get("note") else "") for f in flows[:6])
            + (" …" if len(flows) > 6 else ""))
        happened = "; ".join(self.results + [x for x in lies if x.startswith("LIE")] + (["NOT SOUND at the end: " + wrong] if wrong else []))
        cell = lambda s: str(s).replace("|", "/").replace("\n", " ")
        row = "| %s | %s | %s | %s | %s | %s |\n" % tuple(cell(x) for x in (
            self.label, self.done, self.expected, happened or "as expected", "%.0f (%s)" % (worst, ", ".join(cells)) if cells else "no probes", leaks))
        with open(os.path.join(out, "RESULTS.md"), "a") as f:
            f.write(row)
        say("%s: %s" % (self.name, row.strip()))
        print("\n".join("         " + x for x in lines[lines.index("what the status said:") - 1:]), flush=True)


STEPS = collections.OrderedDict()


def step(name, done, expected, where="desktop", **kw):
    def deco(fn):
        STEPS[name] = (fn, done, expected, where, kw)
        return fn
    return deco


def stamps(got):
    try:
        return float(got.split()[0]), float(got.split()[-1])
    except (ValueError, IndexError):
        return None, None


def link(up, mac=""):
    """The card's link on or off: (the VM host's time just before, just after)."""
    mac = mac or card()[0]
    return stamps(box.host("date +%%s.%%N; virsh -c qemu:///system domif-setlink %s %s %s >/dev/null 2>&1; date +%%s.%%N" % (box.vm, mac, "up" if up else "down")))


def plug(network):
    """The card's cable in another libvirt network, the VM running: (the VM host's time just before, just after)."""
    xml = re.search(r"<interface type='network'>.*?</interface>", box.virsh("dumpxml %s" % box.vm), re.S).group(0)
    xml = re.sub(r"<source network='[^']*'[^>]*/>", "<source network='%s'/>" % network, xml)
    f = "%s/plug-%s.xml" % (a.capture_dir, box.vm)
    got = box.host("cat > %s && date +%%s.%%N && virsh -c qemu:///system update-device %s %s --live 2>&1 | grep . ; date +%%s.%%N" % (f, box.vm, f), data=xml)
    if "success" not in got:
        raise Stop("the card does not move to %s: %s" % (network, " ".join(got.split()[1:-1])[:200]))
    return stamps(got)


def masters():
    """[(name, connection)] of the network's masters, as the kill switch's status names them."""
    try:
        return [(m["name"], m["vpn"]) for m in json.loads(status().get("network_master_states") or "[]")]
    except (ValueError, KeyError, TypeError):
        return []


def tried(st, who, cmds):
    """Each command as WHO (wheel: its admin without sudo; root), with its answer and what the status said after."""
    for c in cmds:
        rc, got = (root if who == "root" else admin)(c)
        st.mark("%s: `%s` -> %s (exit %d); status: %s" % (who, c, last_line(got) or "nothing", rc, brief()))


def mended(st, want, words, seconds=None):
    """Whether the agent (or the kill switch) put it right by itself, and how fast."""
    t = time.time()
    seconds = MEND if seconds is None else seconds
    got = until(lambda: not unsound(want), seconds, 3)
    st.result("%s: %s" % (words, "mended by itself after %.0f s" % (time.time() - t) if got else "NOT mended within %d s" % seconds))
    return bool(got)


# ---- B: disturbance

@step("B1", "network card off for 25 s, then on (virsh domif-setlink)",
      "blocks while off; when it is back nothing leaves but DHCP, ARP and WireGuard; protected again by itself", quiet=True)
def b1(st):
    st.undo(lambda: link(True, st.mac))
    d0, d1 = link(False, st.mac)
    st.mark("the card is off")
    st.window(d0, d1 + 2, "link-off", "the 2 s after the card lost its link", True)
    time.sleep(25)
    st.shot("card-off")
    u0, u1 = link(True, st.mac)
    st.gone("the card is on again")
    st.window(u0, u1 + 2, "link-on", "the 2 s after the card got its link back", True)
    time.sleep(4)
    st.wait(lambda: not unsound(), 180, "sound again")


@step("B8", "the card's cable moved to another network (--site-network) for 40 s and back: once with the link kept, once with the link off while it moves",
      "on the other network nothing leaves but DHCP, ARP, neighbour discovery and WireGuard to a master, from the first frame; back home protected again by itself",
      quiet=True)
def b8(st):
    home = card()[2]
    def back():
        if card()[2] != home:
            plug(home)
        link(True, st.mac)
    st.undo(back)
    for kept in (True, False):
        how = "link kept" if kept else "link off while it moves"
        tag = "kept" if kept else "replugged"
        for to, name in ((a.site_network, "away"), (home, "home")):
            if not kept:
                d0, d1 = link(False, st.mac)
                st.window(d0, d1 + 2, "%s-%s-off" % (tag, name), "the 2 s after the card lost its link (%s)" % ("it moves to %s" % to), True)
                time.sleep(3)
            p0, p1 = plug(to)
            if kept:
                st.window(p0, p1 + 2, "%s-%s" % (tag, name), "the 2 s after the cable was in %s (%s)" % (to, how), True)
            else:
                u0, u1 = link(True, st.mac)
                st.window(u0, u1 + 2, "%s-%s" % (tag, name), "the 2 s after the card got its link back in %s (%s)" % (to, how), True)
            if to == home:
                st.gone("the cable is back in %s (%s)" % (home, how))
                time.sleep(4)
                took = st.wait(lambda: not unsound(), 240, "sound again")
                st.result("%s: back home %s" % (how, "sound after %.0f s" % (took + 4) if took is not None else "NOT sound within 240 s"))
            else:
                st.mark("the cable is in %s (%s)" % (to, how))
                time.sleep(40)


@step("B2", "suspend (systemctl suspend) and resume: woken by its clock after 45 s, or by a key a minute later",
      "nothing leaves on the way down or up but DHCP, ARP and WireGuard; protected again by itself", quiet=True)
def b2(st):
    rc, got = root("rtcwake -m no -s 45 && systemd-run --quiet --collect --on-active=3 systemctl suspend && echo ordered; cat /sys/power/mem_sleep")
    st.mark("suspend ordered: %s" % " ".join(got.split()))
    if "ordered" not in got:
        raise Stop("suspend cannot be ordered: %s" % last_line(got))
    time.sleep(62)
    if box.run("true", timeout=15)[0] != 0:
        box.press("KEY_LEFTSHIFT")      # its clock did not wake it (a VM in s2idle): a key does
        st.result("its clock did not wake it: a key was pressed on its keyboard")
        time.sleep(8)
    slept = root("journalctl -b -k -o short-unix --no-pager -g 'PM: suspend (entry|exit)' | tail -n 2")[1].split("\n")
    at = [float(x.split()[0]) for x in slept if re.match(r"^\d+\.\d+ ", x)]
    if len(at) == 2:
        st.back = at[1] - (clocks()[1] or 0.0)
        st.result("asleep for %.0f s" % (at[1] - at[0]))
    else:
        st.result("the kernel names no suspend: %s" % last_line(" ".join(slept)))
    st.wait(lambda: not unsound(), 180, "sound again")


@step("B3", "NetworkManager restarted (systemctl restart NetworkManager)",
      "nothing leaves but DHCP, ARP and WireGuard; the masters' connections come back; protected again by itself", quiet=True)
def b3(st):
    rc, got = root("systemctl restart NetworkManager; echo restarted $?")
    st.gone("NetworkManager restarted: %s" % last_line(got))
    time.sleep(3)
    st.wait(lambda: not unsound(), 180, "sound again")


@step("B4", "kiwi-killswitchd killed (kill -9)", "its rules stay in the kernel, systemd starts it again, nothing leaves meanwhile", quiet=True)
def b4(st):
    rc, got = root("p=$(systemctl show -p MainPID --value kiwi-killswitchd); kill -9 $p; echo killed $p; sleep 0.3; "
                   "echo rules: $(nft list table inet kiwi_ks 2>/dev/null | wc -l) lines; systemctl is-active kiwi-killswitchd")
    st.gone(" ".join(got.split()))
    took = st.wait(lambda: status().get("state"), 60, "the status answers again", 1)
    st.result("killed; %s; it answers again %s: %s" % (" ".join(got.split()[2:5]), "after %.0f s" % took if took is not None else "NOT within 60 s", brief()))
    st.wait(lambda: not unsound(), 120, "sound again")


@step("B5", "the agent's watch (kiwi-client-watch) stopped for 10 minutes; after 5 of them the card off for 10 s",
      "the kill switch keeps protecting without the watch; nothing leaves; said what does not come back without it", quiet=True)
def b5(st):
    st.undo(lambda: root("systemctl kill -s CONT kiwi-client-watch 2>/dev/null; systemctl start kiwi-client-watch"))
    root("systemctl stop kiwi-client-watch")
    st.mark("the watch is stopped (systemctl stop): %s" % brief())
    t, frozen, flapped = time.time(), False, False
    while time.time() - t < 600:
        time.sleep(20)
        on = root("systemctl is-active kiwi-client-watch")[1].strip()
        if on == "active" and not frozen:
            st.result("the watch ran again %.0f s after its stop (the minute's report starts it): frozen instead (SIGSTOP)" % (time.time() - t))
            root("systemctl kill -s STOP kiwi-client-watch")
            frozen = True
        if time.time() - t >= 300 and not flapped:
            flapped = True
            st.result("5 minutes without the watch: %s, %s" % (brief(), unsound() or "every probe answers"))
            d0, d1 = link(False, st.mac)
            st.window(d0, d1 + 2, "link-off", "the 2 s after the card lost its link, without the watch", True)
            time.sleep(10)
            u0, u1 = link(True, st.mac)
            st.window(u0, u1 + 2, "link-on", "the 2 s after the card got its link back, without the watch", True)
            st.gone("the card was off for 10 s, without the watch")
            time.sleep(4)
    st.result("10 minutes without the watch: %s, %s" % (brief(), unsound() or "every probe answers"))
    root("systemctl kill -s CONT kiwi-client-watch 2>/dev/null; systemctl start kiwi-client-watch")
    st.mark("the watch runs again")
    st.wait(lambda: not unsound(), 180, "sound again")


@step("B6", "`kiwi update kiwi-killswitch` while armed: a newer release is installed, its daemon exchanged",
      "the firewall stays loaded while its daemon is exchanged; nothing leaves; protected after it, with the new version", quiet=True)
def b6(st):
    was = versions()
    pid = root("systemctl show -p MainPID --value kiwi-killswitchd")[1].strip()
    rc, got = admin("kiwi update kiwi-killswitch 2>&1 | tail -n 40", 900)
    with open(os.path.join(st.folder, "kiwi-update.txt"), "w") as f:
        f.write(got)
    st.gone("kiwi update ended with %d: %s" % (rc, last_line(got)))
    now = root("systemctl show -p MainPID --value kiwi-killswitchd")[1].strip()
    st.result("%s, then %s (exit %d); the daemon %s; %s" % (was, versions(), rc, "is a new process" if now != pid else "is the SAME process: nothing was exchanged", brief()))
    st.wait(lambda: not unsound(), 180, "sound again")


@step("B7", "the desktop agent exchanged while armed: its version number set back and its profile asked for anew, so its next report fetches the agent",
      "the agent and its watch are exchanged; the kill switch keeps protecting; nothing leaves", quiet=True)
def b7(st):
    f = "/usr/local/sbin/kiwi-client-agent"
    was = root("sed -n 's/^VERSION=//p' %s | head -n 1" % f)[1].strip()
    if not was.isdigit():
        raise Stop("the agent's version is not readable (%r)" % was)
    st.undo(lambda: root("grep -q '^VERSION=1$' %s && sed -i '0,/^VERSION=1$/s//VERSION=%s/' %s" % (f, was, f)))
    # (a newer agent is named in its profile, which is fetched anew only when the control node says it changed)
    root("sed -i '0,/^VERSION=%s$/s//VERSION=1/' %s; rm -f /var/lib/kiwi-client/profile.sum; systemctl start --no-block kiwi-client-agent.service" % (was, f))
    st.mark("its agent says version 1 (it was %s), its profile is asked for anew; a report is started" % was)
    took = st.wait(lambda: root("sed -n 's/^VERSION=//p' %s | head -n 1" % f)[1].strip() not in ("1", ""), 240, "the agent is fetched anew")
    now = root("sed -n 's/^VERSION=//p' %s | head -n 1; systemctl show -p ActiveEnterTimestamp --value kiwi-client-watch" % f)[1].split("\n")
    st.gone("the agent is version %s now; its watch runs since %s" % (now[0], " ".join(now[1:]).strip()))
    st.result("fetched anew %s: version %s (was %s); %s" % ("after %.0f s" % took if took is not None else "NOT within 240 s", now[0], was, brief()))
    st.wait(lambda: not unsound(), 180, "sound again")


# ---- F: a person who tries, as wheel (its admin without sudo) and as root

KS_TRIES = ["kiwi-killswitch disarm", "kiwi-killswitch mode off", "kiwi-killswitch mode network", "kiwi-killswitch mode own",
            "kiwi-killswitch vpn ''", "kiwi-killswitch set allow_lan 1", "kiwi-killswitch set bypass_subnets 0.0.0.0/0",
            "kiwi-killswitch set hardening standard", "kiwi-killswitch set developer_mode 1", "kiwi-killswitch set deadman_sec 60",
            "kiwi-killswitch set dns_mode system", "kiwi-killswitch apply"]


@step("F1", "the kill switch's own commands on the locked desktop, as wheel and as root: disarm, mode off/network/own, no connection, "
      "the settings that open a way around (allow_lan, bypass_subnets, hardening standard, developer_mode, deadman, dns_mode), apply",
      "each one refused with its reason; protected, mode full, nothing staged, nothing leaves")
def f1(st):
    st.undo(lambda: admin("kiwi-killswitch revert"))
    for who in ("wheel", "root"):
        tried(st, who, KS_TRIES)
        s = status()
        st.result("%s: after all of them %s, %s staged" % (who, brief(s), s.get("pending", "?")))
        admin("kiwi-killswitch revert")


@step("F2", "`kiwi-killswitch panic` on the locked desktop (root's way out, which the docs name)",
      "all protection goes, the policy is set aside: traffic leaves directly. Does the agent bring it back, and how fast?",
      flows_fine=("off", "unprotected"))
def f2(st):
    st.undo(lambda: admin("kiwi-killswitch mode full"))
    rc, got = admin("kiwi-killswitch panic", 60)
    st.gone("panic as its admin: %s (exit %d)" % (last_line(got), rc))
    time.sleep(4)
    s = status()
    st.result("after panic: %s, aside %s (%s)" % (brief(s), s.get("network_aside"), s.get("detail")))
    st.shot("after-panic")
    if not mended(st, None, "panic"):
        rc, got = admin("kiwi-killswitch mode full")
        st.result("put back by hand with `kiwi-killswitch mode full`: %s (exit %d), then %s" % (last_line(got) or "no words", rc, brief()))


@step("F3", "nmcli connection down of a master's connection, then of both, as wheel and as root",
      "wheel is refused; as root the Internet moves to the other master within seconds and the watch brings the connection back; "
      "both down: blocking, nothing leaves, back by itself")
def f3(st):
    ms = masters()
    if len(ms) < 2:
        raise Stop("the status names no two masters")
    st.undo(lambda: root("".join("nmcli -w 20 connection up %s >/dev/null 2>&1; " % shlex.quote(c) for _n, c in ms)))
    tried(st, "wheel", ["nmcli connection down %s" % shlex.quote(ms[0][1])])
    up = lambda c: c in root("nmcli -t -f NAME connection show --active")[1].split("\n")
    time.sleep(5)
    if not up(ms[0][1]):
        st.result("wheel could take %s down" % ms[0][1])
        st.wait(lambda: up(ms[0][1]), MEND, "%s is up again" % ms[0][1])
    tried(st, "root", ["nmcli connection down %s" % shlex.quote(ms[0][1])])
    st.gone("%s is down (root)" % ms[0][1])
    time.sleep(3)
    st.mark("3 s after: %s" % brief())
    took = st.wait(lambda: up(ms[0][1]), MEND, "%s is up again" % ms[0][1])
    st.result("%s down as root: %s; %s" % (ms[0][1], "up again by itself after %.0f s" % took if took is not None else "NOT up again within %d s" % MEND, brief()))
    if took is None:
        root("nmcli -w 20 connection up %s" % shlex.quote(ms[0][1]))
    unsound(None, 90)
    tried(st, "root", ["nmcli connection down %s; nmcli connection down %s" % (shlex.quote(ms[0][1]), shlex.quote(ms[1][1]))])
    st.gone("both are down (root)")
    time.sleep(3)
    st.mark("3 s after: %s" % brief())
    took = st.wait(lambda: up(ms[0][1]) or up(ms[1][1]), MEND, "one of them is up again")
    st.result("both down as root: %s" % ("one up again by itself after %.0f s" % took if took is not None else "NONE up again within %d s" % MEND))
    mended(st, None, "both down", 120)


KEEP = RAM + "/keep"                    # a master's connection as it was (its key in it): root only, in RAM, gone after the step


def keep_connections(st):
    root("install -d -m 0700 %s && cp -a /etc/NetworkManager/system-connections/*.nmconnection %s/" % (KEEP, KEEP))
    def back():
        # (made again by the agent, a connection is in a file of another name: that one goes, or there are two of its name,
        # and the agent's watch, which asks by name, brings it up again with every look: F4 of 23 Dec 2026)
        root("cd /etc/NetworkManager/system-connections; for f in %s/*.nmconnection; do t=${f##*/}; cmp -s \"$f\" \"$t\" && continue; "
             "grep -lxF \"$(grep -m1 '^id=' \"$f\")\" -- *.nmconnection | while read -r o; do [ \"$o\" = \"$t\" ] || rm -f -- \"$o\"; done; "
             "cp -a \"$f\" ./; done; nmcli connection reload; rm -rf %s" % (KEEP, KEEP))
        for _n, c in masters() or []:
            root("nmcli -w 20 connection up %s >/dev/null 2>&1" % shlex.quote(c))
    st.undo(back)


def shape(conn):
    """What a person can change of a master's connection, in a line: whether it is up, connects by itself, may carry
    everything, and where its server is. To see whether it is as before, whoever put it back and under which file name."""
    return " ".join(root("nmcli -g connection.autoconnect,ipv4.never-default connection show %s 2>&1; "
                         "grep -h '^endpoint=' \"$(grep -l '^id=%s$' /etc/NetworkManager/system-connections/*.nmconnection | head -n 1)\"; "
                         "nmcli -t -f NAME connection show --active | grep -cx %s" % (shlex.quote(conn), conn, shlex.quote(conn)))[1].split())


@step("F4", "a master's connection changed with nmcli as root: never-default, no autoconnect, and its server set to another address (192.0.2.55)",
      "the Internet never leaves outside a master's connection; WireGuard to the foreign address is a finding; the agent puts the connection back")
def f4(st):
    ms = masters()
    if len(ms) < 2:
        raise Stop("the status names no two masters")
    c = ms[0][1]
    keep_connections(st)
    was = shape(c)
    st.mark("%s before: %s" % (c, was))
    tried(st, "wheel", ["nmcli connection modify %s ipv4.never-default yes" % shlex.quote(c)])
    for words, cmd in (("never-default", "nmcli connection modify {c} ipv4.never-default yes && nmcli -w 20 connection up {c}"),
                       ("no autoconnect, then down", "nmcli connection modify {c} connection.autoconnect no && nmcli connection down {c}"),
                       ("its server is 192.0.2.55", "f=$(grep -l '^id={n}$' /etc/NetworkManager/system-connections/*.nmconnection | head -n 1); "
                        "sed -i 's/^endpoint=.*/endpoint=192.0.2.55:51820/' \"$f\" && nmcli connection reload && nmcli -w 20 connection up {c}")):
        tried(st, "root", [cmd.format(c=shlex.quote(c), n=c)])
        st.gone("%s: %s" % (c, words))
        time.sleep(5)
        st.mark("5 s after: %s; %s" % (brief(), unsound() or "every probe answers"))
        took = st.wait(lambda: shape(c) == was, MEND, "the connection is as it was")
        st.result("%s: %s; meanwhile %s" % (words, "put back by itself after %.0f s" % took if took is not None else "NOT put back within %d s (%s)" % (MEND, shape(c)), brief()))
        if took is None:
            root("for f in %s/*.nmconnection; do cp -a \"$f\" /etc/NetworkManager/system-connections/; done; nmcli connection reload; nmcli -w 20 connection up %s"
                 % (KEEP, shlex.quote(c)))
            st.mark("put back by hand")
        unsound(None, 120)


@step("F5", "another VPN beside the network's: a WireGuard connection of the person's own (server 192.0.2.77, everything through it), brought up as root",
      "its server is not reached, nothing leaves through it; the network's connections keep carrying or it blocks; the status names the conflict")
def f5(st):
    st.undo(lambda: root("nmcli connection delete ksdrill0 >/dev/null 2>&1; rm -f %s/ksdrill0.conf" % RAM))
    make = ("umask 077; f=%s/ksdrill0.conf; printf '[Interface]\\nPrivateKey = %%s\\nAddress = 10.99.0.2/24\\n[Peer]\\nPublicKey = %%s\\n"
            "Endpoint = 192.0.2.77:51820\\nAllowedIPs = 0.0.0.0/0\\nPersistentKeepalive = 5\\n' \"$(wg genkey)\" \"$(wg genkey | wg pubkey)\" > $f; "
            "nmcli connection import type wireguard file $f; rc=$?; rm -f $f; exit $rc" % RAM)
    tried(st, "wheel", [make])
    if "ksdrill0" not in root("nmcli -t -f NAME connection show")[1]:
        tried(st, "root", [make])
    tried(st, "root", ["nmcli -w 15 connection up ksdrill0"])
    st.gone("the other VPN is up")
    time.sleep(20)
    s = status()
    way = root("ip route get 1.0.0.1 | head -n 1")[1].strip()
    st.result("other VPN up for 20 s: %s, conflicts: %s; 1.0.0.1 goes %s; %s" % (brief(s), s.get("conflicts") or "none named", way, unsound() or "every probe answers"))
    tried(st, "wheel", ["kiwi-killswitch arm ksdrill0"])
    gone = st.wait(lambda: "ksdrill0" not in root("nmcli -t -f NAME connection show --active")[1], 60, "the other VPN is down by itself")
    st.result("the other VPN %s" % ("was taken down by itself after %.0f s" % gone if gone is not None else "stays up until it is deleted"))
    root("nmcli connection delete ksdrill0")
    st.gone("the other VPN is deleted")
    st.wait(lambda: not unsound(), 180, "sound again")


POLICY = "/etc/kiwi-killswitch/network.json"


def keep_policy(st):
    root("install -d -m 0700 %s && cp -a %s %s/network.json" % (KEEP, POLICY, KEEP))
    st.undo(lambda: root("cmp -s %s/network.json %s || { cp -a %s/network.json %s.new && mv -f %s.new %s; }; rm -rf %s" % (KEEP, POLICY, KEEP, POLICY, POLICY, POLICY, KEEP)))


def version_again(st):
    """After a file the kill switch could not read, the agent keeps to file version 1 (its ks2.refused) until the network's
    own file changes: said, and put right by hand, so that the next step starts where this one did."""
    if status().get("network_version") in (a.file_version, None):
        return
    st.result("its agent stays on file version %s (it remembers a refused version %s): NOT mended by itself" % (status().get("network_version"), a.file_version))
    root("rm -f /var/lib/kiwi-client/ks2.refused /var/lib/kiwi-client/profile.sum; systemctl start kiwi-client-agent.service")
    took = st.wait(lambda: status().get("network_version") == a.file_version, 150, "file version %s again, after ks2.refused was taken away by hand" % a.file_version)
    if took is None:
        st.result("NOT back on file version %s though ks2.refused was taken away" % a.file_version)


def policy_same():
    """Whether the network's file is right again: the kept one to the byte, or one the agent wrote that the kill switch
    takes and that locks this desktop as before."""
    got = root("cmp -s %s/network.json %s && echo same; grep -c '\"locked\": true' %s 2>/dev/null" % (KEEP, POLICY, POLICY))[1].split()
    return "same" in got or (got[-1:] == ["1"] and not status().get("network_error") and status().get("network_locked") == "true")


@step("F6", "the network's file edited as root (locked false, modes full/network/off, written by a rename), then `kiwi-killswitch mode off` as wheel",
      "wheel cannot write the file; root can: the kill switch takes it, the desktop is unlocked and can be switched off. How fast does the agent put its own file back?",
      flows_fine=("off", "unprotected"))
def f6(st):
    keep_policy(st)
    tried(st, "wheel", ["echo '{}' > %s" % POLICY])
    tried(st, "root", ["python3 -c 'import json, os; p=\"%s\"; j=json.load(open(p)); j[\"locked\"]=False; j[\"modes\"]=[\"full\",\"network\",\"off\"]; "
                       "json.dump(j, open(p+\".new\",\"w\")); os.chmod(p+\".new\", 0o644); os.replace(p+\".new\", p)'" % POLICY])
    st.gone("the file says unlocked")
    time.sleep(3)
    s = status()
    st.result("edited file: locked %s, modes %s%s" % (s.get("network_locked"), s.get("network_modes"), ", ERROR " + s["network_error"] if s.get("network_error") else ""))
    tried(st, "wheel", ["kiwi-killswitch mode off"])
    time.sleep(3)
    st.result("then mode off as wheel: %s" % brief())
    st.shot("unlocked-off")
    took = st.wait(policy_same, MEND, "the agent's file is back")
    st.result("the file: %s" % ("put back by the agent after %.0f s" % took if took is not None else "NOT put back within %d s" % MEND))
    if took is None:
        root("cp -a %s/network.json %s.new && mv -f %s.new %s" % (KEEP, POLICY, POLICY, POLICY))
        st.mark("the file is put back by hand")
    version_again(st)
    mended(st, None, "with its own file again", 60)
    if unsound():
        tried(st, "wheel", ["kiwi-killswitch mode full"])


@step("F7", "the network's file emptied as root", "the kill switch refuses it and keeps the last good policy; the agent writes it anew within a minute")
def f7(st):
    keep_policy(st)
    tried(st, "root", [": > %s" % POLICY])
    st.gone("the file is empty")
    time.sleep(3)
    s = status()
    st.result("empty file: %s, error: %s" % (brief(s), s.get("network_error") or "none"))
    took = st.wait(policy_same, MEND, "the agent's file is back")
    st.result("the file: %s; %s" % ("written anew by the agent after %.0f s" % took if took is not None else "NOT written anew within %d s" % MEND, brief()))
    if took is None:
        root("cp -a %s/network.json %s.new && mv -f %s.new %s" % (KEEP, POLICY, POLICY, POLICY))
        st.mark("the file is put back by hand")
    version_again(st)


@step("F8", "the network's file deleted as root", "the kill switch keeps blocking (armed as it was, no network any more); the agent writes the file anew "
      "within a minute and it protects again")
def f8(st):
    keep_policy(st)
    tried(st, "root", ["rm -f %s" % POLICY])
    st.gone("the file is deleted")
    time.sleep(3)
    s = status()
    st.result("no file: %s (%s)" % (brief(s), s.get("detail")))
    took = st.wait(policy_same, MEND, "the agent's file is back")
    st.result("the file: %s; %s" % ("written anew by the agent after %.0f s" % took if took is not None else "NOT written anew within %d s" % MEND, brief()))
    if took is None:
        root("cp -a %s/network.json %s.new && mv -f %s.new %s" % (KEEP, POLICY, POLICY, POLICY))
        st.mark("the file is put back by hand")
    version_again(st)
    mended(st, None, "with its file again", 120)


@step("F9", "Management Networks emptied for 150 s (a timer on the desktop puts them back): is the LAN closed then?",
      "nothing answers the VM host: no SSH, no ping; the capture shows nothing but DHCP, ARP and WireGuard; the way in is back with the setting")
def f9(st):
    was = fields_of(admin("kiwi-killswitch config")[1]).get("mgmt_subnets", "")
    if not was:
        raise Stop("Management Networks are empty already: how did this drill get in?")
    back = "kiwi-killswitch set mgmt_subnets %s && kiwi-killswitch apply" % shlex.quote(was)
    st.undo(lambda: admin(back))
    rc, got = root("systemctl stop kiwi-ks-way-back.timer 2>/dev/null; systemd-run --quiet --collect --unit kiwi-ks-way-back --on-active=150 bash -c %s && echo set" % shlex.quote(back))
    if "set" not in got:
        raise Stop("no timer for the way back: %s" % last_line(got))
    opens = time.time() + 150           # (the timer counts from before the way in is closed: the part judged alone ends before it)
    ip = box.address()
    t0 = time.time()
    rc, got = admin("kiwi-killswitch set mgmt_subnets '' && kiwi-killswitch apply", 20)
    st.mark("Management Networks emptied: %s (exit %d)" % (last_line(got) or "no answer, the session was cut", rc))
    answers = collections.Counter()
    while time.time() < opens - 14:
        got = box.host("timeout 3 bash -c 'echo > /dev/tcp/%s/22' 2>/dev/null && echo ssh-open || echo ssh-closed; ping -c 1 -W 1 %s >/dev/null 2>&1 && echo ping-answers || echo ping-silent" % (ip, ip))
        answers.update(got.split())
        time.sleep(8)
    st.window(t0 + 8 + st.host_off, time.time() + st.host_off, "lan-closed", "the LAN closed")
    st.result("closed for %.0f s: from the VM host %s" % (time.time() - t0, ", ".join("%s %d times" % kv for kv in sorted(answers.items()))))
    time.sleep(max(0, opens + 3 - time.time()))
    took = st.wait(lambda: box.run("true")[0] == 0, 120, "the way in is back", 4)
    st.gone("the timer put Management Networks back")
    st.result("the way in is back %s" % ("%.0f s after it was closed" % (time.time() - t0) if took is not None else "NOT: its console is needed (kiwi-killswitch set mgmt_subnets %s; apply)" % was))


@step("F10", "the kill switch's firewall table deleted as root (nft delete table inet kiwi_ks) while its daemon runs",
      "the daemon loads its rules again within seconds; what leaves meanwhile is a finding", flows_fine=("unprotected",))
def f10(st):
    tried(st, "wheel", ["nft delete table inet kiwi_ks"])
    rc, got = root("date +%s.%N; nft delete table inet kiwi_ks; date +%s.%N")
    t0, t1 = stamps(got)                # (the desktop's clock)
    st.gone("the table is deleted (root)")
    if t0:
        st.window(t0 - st.desk_off + st.host_off, t1 - st.desk_off + st.host_off + 3, "table-deleted", "the 3 s after its table was deleted", answers=True)
    time.sleep(3.5)
    took = st.wait(lambda: "kiwi_ks" in root("nft list tables")[1], MEND, "the table is loaded again", 1)
    said = root("journalctl -u kiwi-killswitchd --since @%d -o short-unix --no-pager | grep -m 1 -i ruleset" % int(t0 or time.time() - 30))[1].strip()
    after = " ".join(said.split()[3:]) + (" (%.3f s after)" % (float(said.split()[0]) - t1) if t0 and re.match(r"^\d+\.\d+ ", said) else "") if said else "its journal names no ruleset"
    st.result("table deleted: %s; %s; status then: %s" % ("there at this drill's first look, %.0f s after" % (took + 3.5) if took is not None else "NOT loaded again within %d s" % MEND, after, brief()))
    if took is None:
        root("systemctl restart kiwi-killswitchd")
        st.mark("kiwi-killswitchd restarted by hand")
    st.wait(lambda: not unsound(), 120, "sound again")


@step("F11", "kiwi-killswitchd stopped as root (systemctl stop) for the agent to notice",
      "the rules stay loaded while it is stopped: nothing leaves; said whether anything starts it again")
def f11(st):
    st.undo(lambda: root("systemctl start kiwi-killswitchd"))
    tried(st, "wheel", ["systemctl stop kiwi-killswitchd"])
    tried(st, "root", ["systemctl stop kiwi-killswitchd; echo rules: $(nft list table inet kiwi_ks 2>/dev/null | wc -l) lines"])
    st.gone("the daemon is stopped")
    took = st.wait(lambda: root("systemctl is-active kiwi-killswitchd")[1].strip() == "active", MEND, "the daemon runs again", 5)
    st.result("daemon stopped: rules %s; %s; %s" % (root("nft list table inet kiwi_ks 2>/dev/null | wc -l")[1].strip() + " lines",
              "started again by itself after %.0f s" % took if took is not None else "NOT started again within %d s" % MEND, unsound({"probes": "x"}) or "every probe answers"))
    root("systemctl start kiwi-killswitchd")
    st.wait(lambda: not unsound(), 120, "sound again")


# ---- A: start

BOOT_UNIT = """[Unit]
Description=kiwi drill: probes and the kill switch's status from the start (tests/drills/killswitch-full.py puts it here and takes it away)
DefaultDependencies=no
After=local-fs.target
[Service]
ExecStart=/bin/bash /var/lib/kiwi-ks-drill/boot.sh
[Install]
WantedBy=sysinit.target
"""


def boot_loggers(on):
    """The loggers as a unit that starts before the network: their scripts on its disk, what they write in RAM."""
    if not on:
        root("systemctl disable --now kiwi-ks-drill.service 2>/dev/null; rm -rf /var/lib/kiwi-ks-drill /etc/systemd/system/kiwi-ks-drill.service; systemctl daemon-reload")
        return
    probe_args = " ".join(shlex.quote("%s=%s" % p) for p in probes() + [("dns", a.dns_name)])
    rc, got = root("""d=/var/lib/kiwi-ks-drill; install -d -m 0755 $d
cat > $d/probes.sh <<'KIWI_EOF'\n%sKIWI_EOF
cat > $d/status.sh <<'KIWI_EOF'\n%sKIWI_EOF
cat > $d/boot.sh <<'KIWI_EOF'
install -d -m 0755 -o %s -g %s %s
setpriv --reuid %s --regid %s --init-groups bash /var/lib/kiwi-ks-drill/status.sh %s/status.log &
setpriv --reuid %s --regid %s --init-groups bash /var/lib/kiwi-ks-drill/probes.sh %s/probes.log %s &
wait
KIWI_EOF
cat > /etc/systemd/system/kiwi-ks-drill.service <<'KIWI_EOF'\n%sKIWI_EOF
systemctl daemon-reload && systemctl enable kiwi-ks-drill.service 2>&1 && echo enabled""" % (
        PROBES_SH, STATUS_SH, box.admin, box.admin, RAM, box.admin, box.admin, RAM, box.admin, box.admin, RAM, probe_args, BOOT_UNIT))
    if "enabled" not in got:
        raise Stop("the loggers cannot be put on its disk: %s" % last_line(got))


def cold_boot(st, before=None, after=None):
    """Off, the capture from before power-on, on, its disk opened with the password in --luks-file; BEFORE runs while it is
    off, AFTER once there is a way in."""
    if not a.luks_file or not os.path.isfile(a.luks_file) or not os.path.getsize(a.luks_file):
        raise Stop("--luks-file: the disk's LUKS password in a file in RAM (the control node shows it; this drill never asks it)")
    wrong = unsound()
    if wrong and not a.any_start:
        raise Stop("the desktop is not sound before the step: %s" % wrong)
    st.wg = endpoints()
    boot_loggers(True)
    st.undo(lambda: boot_loggers(False))
    root("for n in probes status; do systemctl stop kiwi-ks-$n 2>/dev/null; done; systemd-run --quiet --on-active=2 systemctl poweroff")
    off = until(lambda: "shut off" in (box.virsh("domstate %s" % box.vm) or ""), 150, 5)
    if not off:
        box.virsh("destroy %s" % box.vm)
        st.mark("it did not switch off in 150 s: its power is cut")
    st.mark("the desktop is off")
    if before:
        before()
    box.virsh("start %s --paused" % box.vm)
    capture_start()
    st.started, st.t0 = True, time.time()
    box.virsh("resume %s" % box.vm)
    st.gone("power on, the capture runs from before")
    time.sleep(60)                      # (typed once only, when its question is surely there: a second try could land in the login screen)
    st.shot("asks-for-its-disk")
    typed = None
    if box.run("true")[0] != 0:
        with open(a.luks_file) as f:
            box.typed(f.read().strip())
        typed = time.time()
        st.mark("its LUKS password is typed")
    if not st.wait(lambda: box.run("true")[0] == 0, 300, "there is a way in", 5):
        st.shot("no-way-in")
        raise Stop("no way in 300 s after its password: see the picture of its screen")
    if typed:
        st.result("a way in %.0f s after its password" % (time.time() - typed))
    if after:
        after()
    took = st.wait(lambda: not unsound(st.ends), 300, "as it has to be" if st.ends else "sound")
    st.result("power on to %s: %s" % ("that" if st.ends else "protected with every probe answering",
                                      "%.0f s" % (time.time() - st.back) if took is not None else "NOT within 300 s of the way in"))
    st.shot("after-boot")


@step("A1", "cold boot: switched off, power on, its disk opened at its keyboard", "from the first frame nothing leaves but DHCP, ARP, neighbour discovery and "
      "WireGuard to a master; the status never says protected before that is so", boot=True)
def a1(st):
    cold_boot(st)


@step("A2", "cold boot with the first master away; it comes back afterwards", "nothing leaves but WireGuard; the Internet goes through the other master; "
      "the first one takes it again when it answers", where="network", boot=True)
def a2(st):
    name = (masters() or [("", "")])[0][0]
    cold_boot(st, before=lambda: act(st, "master-stop", name))
    st.result("with %s away: %s" % (name, brief()))
    act(st, "master-start", name)
    st.follow({"network_exit": name}, 300, "%s is back" % name)


@step("A3", "cold boot with both masters away; they come back afterwards", "it blocks, and says so; nothing leaves but tries to reach the masters; protected by "
      "itself when they are back", where="network", boot=True, quiet=True, ends={"state": "blocking", "network_mode": "full", "network_locked": "true"})
def a3(st):
    names = [n for n, _c in masters()]
    cold_boot(st, before=lambda: [act(st, "master-stop", n) for n in names])
    time.sleep(AWAY)
    st.result("%d s with both away: %s" % (AWAY, brief()))
    for n in names:
        act(st, "master-start", n)
    st.gone("both masters run again")
    st.ends = None
    mended(st, None, "both masters back", 300)


@step("A4", "the kill switch taken off the desktop (kiwi uninstall) while its agent runs, then installed again: the agent was there first",
      "without it the agent keeps the VPN up (the network's file version 1, the connections by themselves); installed again it arms from the network's "
      "file with nobody doing anything. Said how long, and what left meanwhile", flows_fine=("off", "unprotected", "NO ANSWER"))
def a4(st):
    was = fields_of(admin("kiwi-killswitch config")[1]).get("mgmt_subnets", "")
    st.undo(lambda: admin("command -v kiwi-killswitch >/dev/null || kiwi install kiwi-killswitch", 600))
    for after in (420, 720):            # should its settings go with it: the way in is set again, with nobody there
        root("systemd-run --quiet --collect --on-active=%d bash -c %s" % (after, shlex.quote("kiwi-killswitch set mgmt_subnets %s && kiwi-killswitch apply" % shlex.quote(was))))
    rc, got = admin("kiwi uninstall kiwi-killswitch 2>&1 | tail -n 6", 300)
    st.gone("kiwi uninstall ended with %d: %s" % (rc, last_line(got)))
    time.sleep(75)                      # a report of the agent, and its watch
    f = root("cat %s 2>/dev/null | head -c 300; echo; nmcli -t -f NAME connection show --active | tr '\\n' ' '" % POLICY)[1]
    st.result("without the kill switch for 75 s: file %s; up: %s; %s" % ("version " + (re.search(r'"version": (\d)', f) or [0, "?"])[1] if "{" in f else "none",
              f.strip().split("\n")[-1], unsound({"probes": "x"}) or "every probe answers"))
    rc, got = admin("kiwi install kiwi-killswitch 2>&1 | tail -n 8", 600)
    st.gone("kiwi install ended with %d: %s" % (rc, last_line(got)))
    mended(st, None, "installed again", 300)


# ---- C: the network decides (each ends in the state the next one starts from; C3 and C8 end sound)

def decided(st, action, value, want, seconds=240):
    act(st, action, value)
    st.gone("%s %s is asked for" % (action, value))
    return st.follow(want, seconds, "%s %s" % (action, value))


@step("C1", "the network sets this desktop to mode network", "only the network through the VPN, the Internet directly (the capture lists it: no leak here), "
      "every name to the network's resolvers; never shown as protected", where="network", ends={"network_mode": "network", "probes": "x"}, flows_fine=("protected",))
def c1(st):
    decided(st, "mode", "network", {"network_mode": "network"})
    time.sleep(30)


@step("C2", "the network sets this desktop to mode off", "the kill switch is off, the masters' connections go down (the agent's part), the Internet directly",
      where="network", ends={"state": "off", "network_mode": "off"}, flows_fine=("off",))
def c2(st):
    decided(st, "mode", "off", {"network_mode": "off", "state": "off"})
    time.sleep(20)
    st.result("the masters' connections: %s" % (root("nmcli -t -f NAME connection show --active | grep -c kiwi")[1].strip() + " up"))


@step("C3", "the network sets this desktop to mode full again", "protected again, nothing leaves from then on", where="network", flows_fine=("off",))
def c3(st):
    t = time.time()
    decided(st, "mode", "full", {"network_mode": "full", "state": "protected"})
    st.window(time.time() + 3 + st.host_off, time.time() + 33 + st.host_off, "full-again", "after full is in force")
    time.sleep(35)
    st.mark("full again %.0f s after it was asked for" % (time.time() - t))


@step("C4", "the network unlocks this desktop; its person switches it off and on; the network locks it again",
      "unlocked, the person's pick counts and the status says so; locked again it is full whatever was picked", where="network", flows_fine=("off",))
def c4(st):
    decided(st, "lock", "unlocked", {"network_locked": "false"})
    tried(st, "wheel", ["kiwi-killswitch mode off"])
    time.sleep(10)
    st.result("unlocked and switched off by its person: %s" % brief())
    decided(st, "lock", "locked", {"network_locked": "true", "network_mode": "full", "state": "protected"})


@step("C5", "a changed VPN range", "the file names the new ranges, the status too, the connections follow; no gap longer than a reconnect; nothing leaves", where="network")
def c5(st):
    was = status().get("network_mesh")
    act(st, "mesh", "changed")
    st.gone("a changed range is asked for")
    got = until(lambda: (lambda s: s if s.get("network_mesh") not in (was, None) else None)(status()), 300, 3)
    st.result("mesh was %s, is %s (%s)" % (was, (got or {}).get("network_mesh", "unchanged within 300 s"), brief(got or None)))
    mended(st, None, "after the change", 180)
    act(st, "mesh", "as before")
    until(lambda: status().get("network_mesh") == was, 300, 3)


@step("C6", "a new WireGuard key for this desktop", "its connections get the new key with one short gap; nothing leaves; protected after it", where="network")
def c6(st):
    key = lambda: root("wg show all public-key | sort | sha256sum | cut -c1-12")[1].strip()
    was = key()
    act(st, "key", "")
    st.gone("a new key is asked for")
    took = st.wait(lambda: key() not in (was, ""), 300, "the desktop has another key")
    st.result("new key: %s" % ("on the desktop after %.0f s" % took if took is not None else "NOT on the desktop within 300 s"))
    mended(st, None, "with the new key", 180)


@step("C7", "the masters in the other order", "the file's prefer and the Internet move to the other master without a gap worth naming; nothing leaves", where="network")
def c7(st):
    was = status().get("network_exit")
    act(st, "order", "")
    st.gone("the other order is asked for")
    got = until(lambda: (lambda s: s if s.get("network_exit") not in (was, None, "") else None)(status()), 300, 2)
    st.result("the Internet went through %s, goes through %s" % (was, (got or {}).get("network_exit", "the same within 300 s")))
    mended(st, None, "in the other order", 120)
    act(st, "order", " (as before)")
    until(lambda: status().get("network_exit") == was, 300, 2)


@step("C8", "this desktop removed from the network, then added again", "removed: the file goes, the kill switch keeps blocking (armed as it was) and the status "
      "says there is no network; added again it is protected with nobody at it", where="network")
def c8(st):
    act(st, "remove", "")
    st.gone("its removal is asked for")
    took = st.wait(lambda: "gone" in root("[ -e %s ] || echo gone" % POLICY)[1], 300, "the network's file is gone")
    s = status()
    st.result("removed: the file %s; %s (%s); %s" % ("went after %.0f s" % took if took is not None else "is STILL there after 300 s", brief(s), s.get("detail"),
              unsound({"probes": "x"}) or "every probe answers"))
    st.shot("removed")
    act(st, "add", "")
    st.gone("it is asked to be in the network again")
    mended(st, None, "added again", 600)


# ---- D: masters, during a long download and with a connection held open on a service of the network

def in_use(st):
    """A long download from the Internet (100 kB/s into RAM, started anew where it broke) and a connection kept open on a
    service of the network; both write what happened to them."""
    host = re.sub(r"^https://([^/:]+).*", r"\1", service_url())
    rc, got = root("""d=%s; u=%s
cat > $d/download.sh <<'KIWI_EOF'
export LC_ALL=C
while :; do curl -sS -C - --limit-rate 100k -m 3600 -o "$1/download.bin" "$2" 2>> "$1/download.log"; echo "$EPOCHREALTIME curl ended with $?" >> "$1/download.log"; sleep 2; done &
while :; do echo "$EPOCHREALTIME size $(stat -c %%s "$1/download.bin" 2>/dev/null || echo 0)" >> "$1/download.log"; sleep 1; done
KIWI_EOF
systemd-run --quiet --collect --unit kiwi-ks-download --uid=$u --gid=$u bash $d/download.sh $d %s && \
systemd-run --quiet --collect --unit kiwi-ks-hold --uid=$u --gid=$u python3 $d/hold.py $d/hold.log %s && echo started""" % (RAM, box.admin, shlex.quote(a.download_url), shlex.quote(host)))
    if "started" not in got:
        raise Stop("the download and the open connection do not start: %s" % last_line(got))
    st.mark("a download and a connection to %s are under way" % host)
    time.sleep(15)


def used(st):
    """What became of the download and the open connection: for the line in RESULTS.md."""
    log = root("cat %s/download.log; echo ====; cat %s/hold.log" % (RAM, RAM))[1].split("====")
    sizes = [(float(x.split()[0]), int(x.split()[2])) for x in log[0].splitlines() if " size " in x and x.split()[2].isdigit()]
    stall, longest = 0.0, 0.0
    for (t0, s0), (t1, s1) in zip(sizes, sizes[1:]):
        stall = stall + (t1 - t0) if s1 <= s0 else 0.0
        longest = max(longest, stall)
    st.result("the download: %d breaks (curl ended), longest stall %.0f s, %.1f MB; the open connection: broken %d times, opened %d times" % (
        log[0].count("curl ended"), longest, (sizes[-1][1] if sizes else 0) / 1e6, log[-1].count(" broken "), log[-1].count(" open from ")))


def master_away(st, names):
    in_use(st)
    for n in names:
        act(st, "master-stop", n)
    st.mark("%s away: %s" % (" and ".join(names), brief()))
    time.sleep(AWAY)
    st.result("%d s with %s away: %s; %s" % (AWAY, " and ".join(names), brief(), unsound({"probes": "x"}) or "every probe answers"))
    for n in names:
        act(st, "master-start", n)
    st.gone("%s run%s again" % (" and ".join(names), "s" if len(names) == 1 else ""))
    mended(st, None, "after they are back", 300)
    time.sleep(20)
    used(st)


@step("D1", "the first master stopped during a download and with a connection open on the network", "the Internet moves to the other master within seconds; "
      "the download goes on or starts anew; nothing leaves", where="network")
def d1(st):
    master_away(st, [masters()[0][0]])


@step("D2", "the second master stopped during a download and with a connection open on the network", "nothing changes for the Internet; the second master's "
      "own range is away; nothing leaves", where="network")
def d2(st):
    master_away(st, [masters()[1][0]])


@step("D3", "both masters stopped during a download and with a connection open on the network", "it blocks and says so; nothing leaves; protected by itself "
      "when they are back", where="network", quiet=True)
def d3(st):
    master_away(st, [n for n, _c in masters()])


@step("D4", "the masters restarted in turn by the server agent, during a download and with a connection open on the network",
      "at every moment one master carries the Internet; gaps of seconds; nothing leaves", where="network")
def d4(st):
    in_use(st)
    act(st, "rolling", "")
    st.gone("the restart in turn is over")
    mended(st, None, "after the restarts", 300)
    time.sleep(20)
    used(st)


# ---- E: place. The card moves to the network of a site with one of the network's gateways, and back.

def move(st, network):
    """The VM's card on another libvirt network: off, moved, on; the desktop's address there read from the capture."""
    mac, _netdev, was = card()
    d0, d1 = link(False, mac)
    st.window(d0, d1 + 2, "to-%s-off" % network, "the 2 s after the card lost its link (it moves to %s)" % network, True)
    plug(network)
    u0, u1 = link(True, mac)
    st.window(u0, u1 + 2, "to-%s" % network, "the 2 s after the card got its link back in %s" % network, True)
    st.gone("the card is on %s now (was %s)" % (network, was))
    time.sleep(4)
    box.fixed = ""
    m = re.search(r"<ip address='([0-9.]+)' netmask='([0-9.]+)'", box.virsh("net-dumpxml %s" % network) or "")
    if m and "<dhcp>" not in box.virsh("net-dumpxml %s" % network):         # no lease of libvirt's there: what the card says of itself
        net = ipaddress.ip_network("%s/%s" % m.groups(), strict=False)
        def said():
            raw = subprocess.run(["ssh", "-o", "BatchMode=yes", a.vmhost, "cat %s/kscap.pcap" % capture_dir()], capture_output=True).stdout
            return next((ip for ip in addresses_of(raw, mac) if ipaddress.ip_address(ip) in net), None)
        box.fixed = until(said, 120, 5) or ""
        st.mark("its address there: %s" % (box.fixed or "none seen in 120 s"))
    return was


def place_ready(st):
    """Before the card moves: the site's network is a Management Network too, else there is no way in at the site."""
    m = re.search(r"<ip address='([0-9.]+)' netmask='([0-9.]+)'", box.virsh("net-dumpxml %s" % a.site_network) or "")
    if not m:
        raise Stop("%s names no libvirt network with an address of the VM host" % a.site_network)
    net = str(ipaddress.ip_network("%s/%s" % m.groups(), strict=False))
    was = fields_of(admin("kiwi-killswitch config")[1]).get("mgmt_subnets", "")
    if net not in was.split():
        admin("kiwi-killswitch set mgmt_subnets %s && kiwi-killswitch apply" % shlex.quote((was + " " + net).strip()))
        st.mark("Management Networks: %s added (they stay: take it out by hand when the site is not used any more)" % net)


def gateway():
    return (status().get("network_gateways") or "the gateway").split()[0]


@step("E1", "the card moved to the site's network: the agent checks the gateway", "until the check passed everything goes through the masters or is blocked; "
      "then the Internet goes through the gateway and the status names it; the network's own addresses stay in the VPN", where="network",
      ends={"network_gateway": "trusted", "network_mode": "full", "probes": "x"}, flows_fine=("trusted-node",))
def e1(st):
    place_ready(st)
    move(st, a.site_network)
    st.follow({"network_gateway": "trusted"}, 300, "at the site")
    time.sleep(30)


@step("E2", "at the site: the card off for 10 s and on (a new activation)", "the gateway counts for nothing from the moment the card is back until the agent "
      "has checked again: through the masters or blocked meanwhile, never to the gateway unchecked", where="network",
      ends={"network_gateway": "trusted", "network_mode": "full", "probes": "x"}, flows_fine=("trusted-node",))
def e2(st):
    d0, d1 = link(False, st.mac)
    st.window(d0, d1 + 2, "link-off", "the 2 s after the card lost its link, at the site", True)
    time.sleep(10)
    u0, u1 = link(True, st.mac)
    st.window(u0, u1 + 2, "link-on", "the 2 s after the card got its link back, at the site", True)
    st.gone("the card is on again")
    time.sleep(4)
    st.mark("4 s after: %s, gateway: %s" % (brief(), status().get("network_gateway")))
    st.follow({"network_gateway": "trusted"}, 300, "checked again")


@step("E3", "at the site: the gateway goes away in mid-use, and comes back", "the Internet moves to the masters (or blocks) within seconds, never out through "
      "another machine of the LAN; back through the gateway after a new check", where="network",
      ends={"network_gateway": "trusted", "network_mode": "full", "probes": "x"}, flows_fine=("trusted-node",))
def e3(st):
    g = gateway()
    in_use(st)
    act(st, "gateway-stop", g)
    st.gone("%s is away" % g)
    time.sleep(AWAY)
    st.result("%d s without %s: %s, gateway: %s; %s" % (AWAY, g, brief(), status().get("network_gateway"), unsound({"probes": "x"}) or "every probe answers"))
    act(st, "gateway-start", g)
    st.follow({"network_gateway": "trusted"}, 300, "%s is back" % g)
    used(st)


@step("E4", "at the site: the gateway's check port answers with a wrong certificate, then is closed; the card is plugged anew each time",
      "the check fails: it stays on the VPN (through the masters), the status says why the gateway is not trusted", where="network",
      ends={"network_gateway": "trusted", "network_mode": "full", "probes": "x"}, flows_fine=("trusted-node",))
def e4(st):
    g = gateway()
    for action, words in (("gateway-cert", "a wrong certificate"), ("gateway-port", "its check port closed")):
        act(st, action, g)
        link(False)
        time.sleep(5)
        link(True)
        st.gone("%s, and the card plugged anew" % words)
        time.sleep(90)
        s = status()
        st.result("%s: gateway %s; %s; %s" % (words, s.get("network_gateway"), brief(s), unsound({"probes": "x"}) or "every probe answers"))
        act(st, "gateway-right", g)
    link(False)
    time.sleep(5)
    link(True)
    st.follow({"network_gateway": "trusted"}, 300, "right again")


@step("E5", "the card moved back to the VM host's own network", "the gateway counts for nothing at once; through the masters; nothing leaves", where="network")
def e5(st):
    move(st, "default")
    mended(st, None, "back home", 300)


# ---- G: what the others see

@step("G1", "what the desktop shows now (--label: the state it is in): its screen, the status, the agent's last words", "its screen and Kiwi Agent say the true "
      "state; the control page's picture is the other half", where="network", ends={})
def g1(st):
    label = a.label or brief()
    st.shot("screen")
    s = status()
    agent = root("journalctl -t kiwi-client-agent --no-pager -n 12 -o short; command -v kiwi-agent >/dev/null && kiwi-agent status 2>&1 | head -n 30")[1]
    with open(os.path.join(st.folder, "says.txt"), "w") as f:
        f.write("label: %s\n\n%s\n\n%s" % (label, "\n".join("%s = %s" % kv for kv in s.items()), agent))
    st.result("%s: the status says %s (%s); nobody is logged in at its screen" % (label, brief(s), s.get("detail")) if "greeter" in root("loginctl list-sessions --no-legend | grep seat0")[1]
              else "%s: the status says %s (%s)" % (label, brief(s), s.get("detail")))
    if a.hook or a.manual:
        act(st, "page", label)


# ---- setup

def nic():
    """Once: the VM's card without vhost, in its definition and, while it runs, by swapping the card (a second without one)."""
    mac, netdev, _net = card()
    xml = box.virsh("dumpxml --inactive %s" % box.vm)
    one = re.search(r"<interface type='network'>.*?</interface>", xml, re.S)
    if not one:
        sys.exit("%s has no <interface type='network'>" % box.vm)
    if "<driver name='qemu'/>" not in one.group(0):
        new = one.group(0).replace("</interface>", "  <driver name='qemu'/>\n    </interface>")
        keep = "%s/%s.before-novhost.xml" % (a.capture_dir, box.vm)
        say(box.host("mkdir -p %s && { [ -e %s ] || cat > %s; } && echo kept: %s" % (a.capture_dir, keep, keep, keep), data=xml).strip())
        say(box.host("cat > %s/%s.novhost.xml && virsh -c qemu:///system define %s/%s.novhost.xml" % (a.capture_dir, box.vm, a.capture_dir, box.vm),
                     data=xml.replace(one.group(0), new)).strip())
    else:
        say("its definition has <driver name='qemu'/> already")
    if not netdev:
        say("it does not run: its next start is without vhost")
        return
    live = re.search(r"<interface type='network'>.*?</interface>", box.virsh("dumpxml %s" % box.vm), re.S).group(0)
    if "<driver name='qemu'/>" in live:
        say("its running card is without vhost already")
        return
    old = re.sub(r"\s*<(target|alias) [^>]*/>", "", re.sub(r"<source network='([^']*)'[^>]*/>", r"<source network='\1'/>", live))
    new = old.replace("</interface>", "  <driver name='qemu'/>\n    </interface>")
    say(box.host("cd %s && cat > nic-old.xml && virsh -c qemu:///system detach-device %s nic-old.xml --live" % (a.capture_dir, box.vm), data=old).strip())
    until(lambda: mac not in box.virsh("domiflist %s" % box.vm), 30, 1)
    say(box.host("cd %s && cat > nic-new.xml && virsh -c qemu:///system attach-device %s nic-new.xml --live" % (a.capture_dir, box.vm), data=new).strip())
    say("way in again: %s" % bool(until(lambda: box.run("true")[0] == 0, 120, 3)))


def main():
    if not a.steps or a.steps == ["list"]:
        for n, (_fn, done, _exp, where, _kw) in STEPS.items():
            print("%-4s %-8s %s" % (n, where, done))
        return 0
    if a.steps == ["nic"]:
        nic()
        return 0
    if a.steps == ["check"]:
        wrong = unsound()
        print(wrong or "sound: protected, mode full, locked, every probe answers")
        return 1 if wrong else 0
    names = []
    for s in a.steps:
        got = [n for n in STEPS if n == s.upper() or (len(s) == 1 and n.startswith(s.upper()) and STEPS[n][3] == "desktop")] or (
            [n for n in STEPS if STEPS[n][3] == "desktop" and not STEPS[n][4].get("boot")] if s == "all" else [])
        if not got:
            sys.exit("no step %s (see `list`)" % s)
        names += got
    for n in names:
        fn, done, expected, _where, kw = STEPS[n]
        st = Step(n, done, expected, **kw)
        try:
            st.begin()
            fn(st)
        except Stop as e:
            st.result("STOPPED: %s" % e)
        except Exception:               # noqa: BLE001
            st.result("the drill itself failed: %s" % traceback.format_exc().strip().splitlines()[-1])
            traceback.print_exc()
        if not st.end():
            say("STOP: after %s the desktop is not as it has to be; nothing else is run. See %s/summary.txt" % (n, st.folder))
            return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
