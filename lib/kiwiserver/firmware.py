"""Firmware updates through fwupd, the firmware updater (the owner, 8 Dec 2026: a button that installs
them on a machine, with a question first, offered only when fwupd has an update).

A machine with fwupd says in its facts which updates fwupd offers for its devices (PROBE, part of
facts.SCRIPT). It asks fwupd at most every six hours, in a unit of its own in the background, and
only from the metadata fwupd has already: nothing is downloaded for the look. Where the system
refreshes that metadata by itself (fwupd-refresh.timer) it stays so, and nothing here turns it on.

`kiwi-server firmware FLEET MACHINE --yes` installs them (INSTALL); a restart finishes them. In the
machine's update window, as its system's updates: the job leaves /run/reboot-required, which the
window's restart of Debian and Armbian already takes, and uCore's since this (coreos.STAGED_REBOOT_SH).
With --now it restarts at once, as Restart does. A machine without fwupd says nothing, and has no button.
"""
import json
import re

from . import util

CACHE = "/run/kiwi-server/firmware"         # the last answer: gone at a restart, when it is out of date anyway
AGE_MINUTES = 360                           # how often fwupd is asked at most
FLAGS = "--no-metadata-check --no-remote-check --no-unreported-check"     # never a download nor a question

# fwupd's answer (JSON, a value a line) as "NAME|ITS VERSION|THE NEWEST OFFERED", a line a device: under
# Devices[], each one's Name and Version and the first of its Releases[] (the newest), read token by token.
# Plain POSIX awk (mawk on Debian), and no single quote: it stands between single quotes.
AWK = r'''
function got(v) {
    gsub(/[|\r\n]/, " ", v)
    if (d == 3 && t[3] == "o" && k[1] == "Devices") {
        if (k[3] == "Name") dev[x[2]] = v
        else if (k[3] == "Version") cur[x[2]] = v
    } else if (d == 5 && t[5] == "o" && k[1] == "Devices" && k[3] == "Releases" && x[4] == 0) {
        if (k[5] == "Name") rel[x[2]] = v
        else if (k[5] == "Version") { to[x[2]] = v; if (x[2] > last) last = x[2] }
    }
}
{
    line = $0; n = length(line); i = 1
    while (i <= n) {
        c = substr(line, i, 1)
        if (c == "\"") {
            if (!match(substr(line, i + 1), /^([^"\\]|\\.)*"/)) break
            s = substr(line, i + 1, RLENGTH - 1); i += RLENGTH + 1
            if (t[d] == "o" && w[d]) { k[d] = s; w[d] = 0 } else got(s)
        } else if (c == "{") { d++; t[d] = "o"; w[d] = 1; k[d] = ""; i++ }
        else if (c == "[") { d++; t[d] = "a"; x[d] = 0; i++ }
        else if (c == "}" || c == "]") { d--; i++ }
        else if (c == ",") { if (t[d] == "a") x[d]++; else w[d] = 1; i++ }
        else if (match(substr(line, i), /^[-+.0-9A-Za-z]+/)) { got(substr(line, i, RLENGTH)); i += RLENGTH }
        else i++
    }
}
END {
    for (j = 0; j <= last; j++) {
        if (!(j in to)) continue
        name = dev[j]
        if ((j in rel) && rel[j] != "") name = rel[j]
        print name "|" cur[j] "|" to[j]
    }
}'''

ASK = ("timeout 120 fwupdmgr get-updates --json %s </dev/null 2>/dev/null" % FLAGS)

# the look, in a unit of its own: a run of the probe is over in seconds, and the agent's unit takes
# what it started with it when it ends. Only an answer fwupd gave (0, or 2: nothing to do) replaces the last.
LOOK = r'''#!/bin/sh
# kiwi-server: which firmware updates fwupd offers (firmware.py), from what fwupd knows already
out=$(%(ask)s)
case $? in 0|2) ;; *) exit 0 ;; esac
printf '%%s\n' "$out" | awk '%(awk)s' | head -n 20 > %(cache)s.new && mv -f %(cache)s.new %(cache)s
''' % {"ask": ASK, "awk": AWK, "cache": CACHE}

PROBE = r'''# the firmware updates fwupd offers (firmware.py): asked at most every six hours, by a unit of its own,
# from what fwupd knows already (nothing is downloaded for it); its last answer is kept in /run
if command -v fwupdmgr >/dev/null 2>&1 && mkdir -p /run/kiwi-server 2>/dev/null && [ -w /run/kiwi-server ]; then
    kv fwupd yes
    if [ -z "$(find %(cache)s -mmin -%(age)d 2>/dev/null)" ]; then
        touch %(cache)s
        cat > %(cache)s.sh <<'KIWI_FIRMWARE_EOF'
%(look)sKIWI_FIRMWARE_EOF
        systemd-run --quiet --collect --unit=kiwi-firmware-look /bin/sh %(cache)s.sh >/dev/null 2>&1 || true
    fi
    while IFS= read -r line; do [ -n "$line" ] && kv firmware "$line"; done < %(cache)s
fi
''' % {"cache": CACHE, "age": AGE_MINUTES, "look": LOOK}

# what `firmware` without --yes asks: the same, at once, without keeping it
LIST = r'''command -v fwupdmgr >/dev/null 2>&1 || { echo "kiwi-firmware: none"; exit 0; }
out=$(%(ask)s)
printf '%%s\n' "$out" | awk '%(awk)s' | head -n 20
echo "kiwi-firmware: listed"
''' % {"ask": ASK, "awk": AWK}

# the install: every update fwupd offers, without a question and without its own restart. Its words and
# its exit code come back; the next look asks fwupd again.
COMMAND = "fwupdmgr update -y --no-reboot-check %s" % FLAGS
INSTALL = r'''command -v fwupdmgr >/dev/null 2>&1 || { echo "kiwi-firmware: none"; exit 0; }
out=$(%(command)s </dev/null 2>&1)
rc=$?
printf '%%s\n' "$out"
rm -f %(cache)s
echo "kiwi-firmware: $rc"
''' % {"command": COMMAND, "cache": CACHE}

# a firmware that takes changes signed by its maker only (its KEK holds no Microsoft key: an ASUS board,
# 23 Nov 2026), as the secureboot-ca hint says it
REFUSED = ("%s's firmware refused the update (Permission denied): it takes changes signed by its maker only. "
           "In its setup (BIOS): Secure Boot, Key Management, Restore Factory Keys after a BIOS update, or append "
           "the certificate to db from a USB stick.")


def mark_script():
    """After the install, for a restart in the update window: /run/reboot-required, as a system update leaves
    it. A uCore machine installed before this takes it in its window from now on (its staged-reboot script
    as coreos.py writes it now: it looked for a new system only)."""
    from .targets import coreos
    return ("mkdir -p /run/kiwi-server\n"
            "[ -e /run/reboot-required ] || echo '*** System restart required ***' > /run/reboot-required\n"
            "f=%(path)s\n"
            "if [ -f \"$f\" ] && ! grep -q reboot-required \"$f\"; then\n"
            "    cat > \"$f.new\" <<'KIWI_EOF'\n%(script)sKIWI_EOF\n"
            "    chmod 0755 \"$f.new\" && mv -f \"$f.new\" \"$f\"\n"
            "fi\n") % {"path": coreos.STAGED_REBOOT_SCRIPT, "script": coreos.STAGED_REBOOT_SH}


def parse_line(value):
    """A `firmware=` line of the facts as {name, version, to}, or None."""
    p = str(value or "").split("|")
    if len(p) != 3 or not p[2].strip():
        return None
    return {"name": p[0].strip()[:80] or "a device", "version": p[1].strip()[:40], "to": p[2].strip()[:40]}


def listed(updates):
    """"System Firmware from 0.1.2 to 0.1.4, UEFI db to 2023": the updates in a line."""
    return ", ".join("%s from %s to %s" % (u["name"], u["version"], u["to"]) if u.get("version") else
                     "%s to %s" % (u["name"], u["to"]) for u in updates or [])


def restart(target, updates):
    """(the sentence, whether the update window does it): what finishes the updates once they are installed.
    Debian, Armbian and uCore restart in their window for an update that waits for it; Fedora CoreOS's
    window (Zincati) restarts it for a new system only, and a machine without a window waits for its next."""
    from . import pieces
    u = dict(updates or {})
    days = [str(d)[:3].capitalize() for d in (u.get("days") or [])] or list(pieces.DAYS)    # none: every day
    words = pieces.window_words(pieces.window_of(dict(u, days=days)))
    if words and target in ("debian", "armbian", "ucore"):
        return "It restarts in its update window (%s) to finish them." % words, True
    if words and target == "coreos":
        return "They are finished at its next restart: its update window restarts it for a new system only.", False
    return "They are finished at its next restart.", False


def now_words(role, modules):
    """What restarting it now means, as Restart on its page says it."""
    out = "It is gone for a few minutes, then back by itself."
    if role == "master":
        out += " It is the master: the VPN and everything reached through it stop until it is back."
    if "control" in (modules or []):
        out += " It runs the control page: the page goes away until it is back."
    return out


def offer(facts, name, target, updates, role="", modules=()):
    """What the page and the app show of a machine's firmware updates, or None when fwupd offers none:
    {list, count, restart, window, ask, ask_now}."""
    found = [u for u in ((facts or {}).get("firmware") or []) if isinstance(u, dict) and u.get("to")]
    if not found:
        return None
    line = listed(found)
    then, window = restart(target, updates)
    now = now_words(role, modules)
    return {"list": line, "count": len(found), "restart": then, "window": window, "now": now,
            "ask": "Install the firmware updates on %s? %s. %s" % (name, line, then),
            "ask_now": "Install the firmware updates on %s and restart it now? %s. %s" % (name, line, now)}


def said(text, name):
    """What the install said, as (state, words): installed, nothing (fwupd had none), none (no fwupd), refused
    (the firmware took no change: Permission denied) or failed."""
    m = re.search(r"^kiwi-firmware: (\S+)\s*$", text or "", re.M)
    if not m:
        return "failed", "%s did not say how the install went" % name
    rc, body = m.group(1), (text or "")[:m.start()].strip()
    if rc == "none":
        return "none", "fwupd, the firmware updater, is not on %s: nothing to install" % name
    if rc == "0":
        return "installed", "%s: the firmware updates are installed" % name
    if rc == "2":
        return "nothing", "fwupd has no firmware update for %s now" % name
    if "permission denied" in body.lower():
        return "refused", REFUSED % name
    last = [x.strip() for x in body.splitlines() if x.strip()][-1:]
    return "failed", "fwupd did not install the firmware updates on %s%s" % (name, ": " + last[0] if last else "")


def found_in(text):
    """The updates LIST printed, as [{name, version, to}]."""
    return [u for u in (parse_line(x) for x in (text or "").splitlines() if not x.startswith("kiwi-firmware:")) if u]


def porcelain(name, found, target, updates):
    """What `firmware --porcelain` prints: the updates, and what restarts it once they are installed."""
    then, window = restart(target, updates)
    return json.dumps({"host": name, "updates": found, "restart": then, "window": window})


def say_found(name, found, target, updates):
    if not found:
        util.say("%s: fwupd offers no firmware update now" % name)
        return
    util.say("%s: fwupd offers %s: %s" % (name, util.count(len(found), "firmware update"), listed(found)))
    util.say(restart(target, updates)[0])
