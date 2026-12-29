"""Firmware updates through fwupd, the firmware updater (the owner, 8 Dec 2026: a button that installs
them on a machine, with a question first, offered only when fwupd has an update).

A machine with fwupd says in its facts which updates fwupd offers for its devices (PROBE, part of
facts.SCRIPT), and what restarts it after an install. It asks fwupd at most every six hours, in a unit
of its own in the background (LOOK). Where the system does not fetch fwupd's list of updates itself
(fwupd-refresh.timer off, as on uCore and Fedora CoreOS), the look fetches it once a day first: the
list only, from fwupd's own source (LVFS), with fwupd's own command.

`kiwi-server firmware FLEET MACHINE --yes` installs them. From the page and the app it gets the
updates the person was shown (--only, a token each: its device and versions); it asks fwupd again and
installs those, device by device, or nothing when the list changed since. An installed update that
needs a restart (fwupd says so per device) leaves /run/reboot-required, which the machine's update
window takes as for a system update, or --now restarts it at once, as Restart does. The window's
restart waits while fwupd writes (targets.window_restart_sh). A machine without fwupd says nothing and has no button.
"""
import hashlib
import json
import re

from . import targets as systems
from . import util

CACHE = "/run/kiwi-server/firmware"         # the last answer: gone at a restart, when it is out of date anyway
AGE_MINUTES = 360                           # how often fwupd is asked at most
REFRESHED = "/var/lib/kiwi-server/fwupd-refreshed"      # when the look last fetched fwupd's list itself
REFRESH_MINUTES = 1440                      # ...once a day at most
FLAGS = "--no-metadata-check --no-remote-check --no-unreported-check"     # never a question, never its own download
# what unlock.py puts there (a test keeps them the same): no restart for updates by itself; only while its rings answer
KEY_ONLY = "/usr/local/sbin/kiwi-key-only"
RINGS_ANSWER = "/usr/local/sbin/kiwi-rings-answer"
DEVICE = re.compile(r"^[0-9a-f]{8,64}$")    # fwupd's device ID: a SHA-1 in hex
TOKEN = re.compile(r"^[0-9a-f]{8,64}:[0-9a-f]{10}$")
TOKENS = re.compile(r"^[0-9a-f]{8,64}:[0-9a-f]{10}(,[0-9a-f]{8,64}:[0-9a-f]{10}){0,49}$")

# fwupd's answer (JSON, a value a line) as "ID|PLUGIN|RESTART|ITS VERSION|THE NEWEST OFFERED|NAME", a line
# a device with an update: under Devices[], each one's DeviceId, Plugin, Flags (needs-reboot or needs-shutdown:
# "restart"), Version and Name, and the first of its Releases[] (the newest), read token by token. Plain
# POSIX awk: run with mawk (Debian, Armbian) and gawk --posix. No single quote: it stands between them.
AWK = r'''
function got(v) {
    gsub(/[|\r\n]/, " ", v)
    if (d == 3 && t[3] == "o" && k[1] == "Devices") {
        if (k[3] == "Name") dev[x[2]] = v
        else if (k[3] == "Version") cur[x[2]] = v
        else if (k[3] == "DeviceId") id[x[2]] = v
        else if (k[3] == "Plugin") plug[x[2]] = v
    } else if (d == 4 && t[4] == "a" && k[1] == "Devices" && k[3] == "Flags") {
        if (v == "needs-reboot" || v == "needs-shutdown") boot[x[2]] = "restart"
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
        if (!(j in to) || !(j in id)) continue
        name = dev[j]
        if ((j in rel) && rel[j] != "") name = rel[j]
        r = "-"
        if (j in boot) r = boot[j]
        p = "-"
        if ((j in plug) && plug[j] != "") p = plug[j]
        print id[j] "|" p "|" r "|" cur[j] "|" to[j] "|" name
    }
}'''

ASK = "timeout 120 fwupdmgr get-updates --json %s </dev/null 2>/dev/null" % FLAGS

# what restarts it after an install, as the machine is set up now: its window's timer, unless its disk opens
# with its key only (KEY_ONLY: no restart by itself), or only while its rings answer; none without a timer
# (forwarded rings, updates off, Fedora CoreOS's Zincati). Sets $w.
HOW = r'''w=none
for t in kiwi-reboot-if-required kiwi-staged-reboot; do
    [ "$(systemctl is-enabled "$t.timer" 2>/dev/null)" = enabled ] && w=window
done
if [ -x %(key)s ] && ! %(key)s >/dev/null; then w=key; elif [ "$w" = window ] && [ -x %(rings)s ]; then w="window rings"; fi
''' % {"key": KEY_ONLY, "rings": RINGS_ANSWER}

# the look, in a unit of its own: a run of the probe is over in seconds, and the agent's unit takes what
# it started with it when it ends. fwupd's list once a day where the system does not fetch it; only an
# answer fwupd gave (0, or 2: nothing to do) replaces the last.
LOOK = r'''#!/bin/sh
# kiwi-server: which firmware updates fwupd offers (firmware.py)
if [ "$(systemctl is-enabled fwupd-refresh.timer 2>/dev/null)" != enabled ] && [ -z "$(find %(refreshed)s -mmin -%(daily)d 2>/dev/null)" ]; then
    mkdir -p %(dir)s && touch %(refreshed)s
    timeout 300 fwupdmgr refresh --no-remote-check --no-unreported-check </dev/null >/dev/null 2>&1
fi
out=$(%(ask)s)
case $? in 0|2) ;; *) exit 0 ;; esac
printf '%%s\n' "$out" | awk '%(awk)s' | head -n 20 > %(cache)s.new && mv -f %(cache)s.new %(cache)s
''' % {"ask": ASK, "awk": AWK, "cache": CACHE, "refreshed": REFRESHED, "daily": REFRESH_MINUTES,
       "dir": REFRESHED.rsplit("/", 1)[0]}

PROBE = r'''# the firmware updates fwupd offers (firmware.py): asked at most every six hours, by a unit of its own;
# its last answer is kept in /run. And what restarts it after an install.
if command -v fwupdmgr >/dev/null 2>&1 && mkdir -p /run/kiwi-server 2>/dev/null && [ -w /run/kiwi-server ]; then
    kv fwupd yes
%(how)s    kv firmware_restart "$w"
    if [ -z "$(find %(cache)s -mmin -%(age)d 2>/dev/null)" ]; then
        touch %(cache)s
        cat > %(cache)s.sh <<'KIWI_FIRMWARE_EOF'
%(look)sKIWI_FIRMWARE_EOF
        systemd-run --quiet --collect --unit=kiwi-firmware-look /bin/sh %(cache)s.sh >/dev/null 2>&1 || true
    fi
    while IFS= read -r line; do [ -n "$line" ] && kv firmware "$line"; done < %(cache)s
fi
''' % {"cache": CACHE, "age": AGE_MINUTES, "look": LOOK, "how": "".join("    " + x + "\n" for x in HOW.splitlines())}

# what the job asks first: the same at once, without keeping it, and how it restarts
LIST = r'''command -v fwupdmgr >/dev/null 2>&1 || { echo "kiwi-firmware: none"; exit 0; }
%(how)secho "kiwi-restart: $w"
out=$(%(ask)s)
printf '%%s\n' "$out" | awk '%(awk)s' | head -n 50
echo "kiwi-firmware: listed"
''' % {"how": HOW, "ask": ASK, "awk": AWK}

COMMAND = "fwupdmgr update -y --no-reboot-check %s" % FLAGS


def prepare_script(host):
    """Before the first install on a machine set up before this: its update window's restart as kiwi-server
    writes it now (targets.window_restart_sh: it waits while fwupd writes, never past the window's end, and
    uCore's takes /run/reboot-required too). uCore: its staged-reboot.sh; Debian and Armbian: window-restart.sh,
    and the unit that runs it. Nothing on a machine without them."""
    from .targets import WINDOW_MARK, WINDOW_SCRIPT, window_restart_sh
    from .targets.coreos import install as coreos
    from .targets.debian import install as debian
    script = window_restart_sh(host)
    return ("put() { cat > \"$1.new\" && chmod 0755 \"$1.new\" && mv -f \"$1.new\" \"$1\"; }\n"
            "f=%(staged)s\n"
            "if [ -f \"$f\" ] && ! grep -q '%(mark)s' \"$f\"; then\n"
            "    put \"$f\" <<'KIWI_EOF'\n%(script)sKIWI_EOF\n"
            "fi\n"
            "u=/etc/systemd/system/kiwi-reboot-if-required.service\n"
            "if [ -f \"$u\" ]; then\n"
            "    if ! grep -q '%(mark)s' %(window)s 2>/dev/null; then\n"
            "        put %(window)s <<'KIWI_EOF'\n%(script)sKIWI_EOF\n"
            "    fi\n"
            "    if ! grep -q %(window)s \"$u\"; then\n"
            "        cat > \"$u.new\" <<'KIWI_EOF'\n%(unit)sKIWI_EOF\n"
            "        mv -f \"$u.new\" \"$u\" && systemctl daemon-reload\n"
            "    fi\n"
            "fi\n") % {"staged": coreos.STAGED_REBOOT_SCRIPT, "mark": WINDOW_MARK, "script": script,
                       "window": WINDOW_SCRIPT, "unit": debian.REBOOT_SERVICE}


def install_script(ids):
    """The install of these devices' updates, one after the other: fwupd's words and exit code for each
    (2: it had nothing to do), without a question and without fwupd's own restart. The next look asks again."""
    ids = [i for i in ids if DEVICE.match(i)]
    return ("command -v fwupdmgr >/dev/null 2>&1 || { echo \"kiwi-firmware: none\"; exit 0; }\n"
            "for id in %s; do\n"
            "    echo \"kiwi-firmware-device: $id\"\n"
            "    %s \"$id\" </dev/null 2>&1\n"
            "    echo \"kiwi-firmware: $id $?\"\n"
            "done\n"
            "rm -f %s\n") % (" ".join(ids), COMMAND, CACHE)


# the list the job got from fwupd, kept as the look keeps it: the page shows it with the next look (stdin)
KEEP = "mkdir -p /run/kiwi-server && cat > %(c)s.new && mv -f %(c)s.new %(c)s" % {"c": CACHE}


def kept(found):
    """The lines KEEP takes: the updates as the look writes them (at most 20)."""
    return "".join("%s|%s|%s|%s|%s|%s\n" % (u["id"], u.get("plugin") or "-", "restart" if u.get("restart") else "-",
                                             u.get("version", ""), u["to"], u["name"]) for u in found[:20])


# after an install that needs a restart: as a system update leaves it, for the update window (or Update everything)
# installed, and in force from the next start: its TPM may not unlock the disk then (selfunlock.FIRMWARE). Firmware, and the keys
# of Secure Boot (db, dbx), which need no restart by fwupd's word
WAITS = "mkdir -p /run/kiwi-server\n: > /run/kiwi-server/firmware-waits\n"
MARK = WAITS + "[ -e /run/reboot-required ] || echo '*** System restart required ***' > /run/reboot-required\n"


def waits(updates):
    """Do these installed updates change what the TPM looks at from the next start on (PCR 7)? Those that need a restart, and
    Secure Boot's keys."""
    return any(u.get("restart") or str(u.get("plugin") or "").lower().replace("-", "_") in ("uefi_db", "uefi_dbx", "uefi_pk", "uefi_kek", "uefi_capsule")
               for u in updates)


# a firmware that takes changes signed by its maker only (its KEK holds no Microsoft key: an ASUS board,
# 23 Nov 2026), as the secureboot-ca hint says it
REFUSED = ("%s's firmware refused %s (Permission denied): it takes changes signed by its maker only. "
           "In its setup (BIOS): Secure Boot, Key Management, Restore Factory Keys after a BIOS update, or append "
           "the certificate to db from a USB stick.")


def parse_line(value):
    """A `firmware=` line of the facts as {id, plugin, restart, version, to, name}, or None."""
    p = str(value or "").split("|", 5)
    if len(p) != 6 or not DEVICE.match(p[0].strip()) or not p[4].strip():
        return None
    return {"id": p[0].strip(), "plugin": p[1].strip()[:40], "restart": p[2].strip() == "restart",
            "version": p[3].strip()[:40], "to": p[4].strip()[:40], "name": p[5].strip()[:80] or "a device"}


def token(u):
    """What the page and the app confirm of an update: its device, and a fingerprint of its versions and name."""
    said = "%s|%s|%s|%s" % (u["id"], u.get("version", ""), u["to"], u.get("name", ""))
    return "%s:%s" % (u["id"], hashlib.sha256(said.encode()).hexdigest()[:10])


def tokens(updates):
    return ",".join(token(u) for u in updates or [])


def is_db(u):
    """Is this the update of Secure Boot's signature database (db): the one that brings Microsoft's 2023
    certificate? Not dbx, its list of what is forbidden."""
    plugin, name = str(u.get("plugin") or "").lower(), str(u.get("name") or "")
    if plugin.replace("-", "_") == "uefi_db":
        return True
    if re.search(r"forbidden|dbx", name, re.I) or plugin.replace("-", "_") == "uefi_dbx":
        return False
    return bool(re.search(r"signature database|\bdb\b", name, re.I))


def listed(updates):
    """"System Firmware from 0.1.2 to 0.1.4, UEFI db to 2023": the updates in a line."""
    return ", ".join("%s from %s to %s" % (u["name"], u["version"], u["to"]) if u.get("version") else
                     "%s to %s" % (u["name"], u["to"]) for u in updates or [])


def restart(target, updates, how=""):
    """(the sentence, whether its update window does it): what finishes the updates once they are installed.
    `how`: what the machine said (HOW): window [rings], key or none; "" from a machine that did not say."""
    from . import pieces
    u = dict(updates or {})
    days = [str(d)[:3].capitalize() for d in (u.get("days") or [])] or list(pieces.DAYS)    # none: every day
    words = pieces.window_words(pieces.window_of(dict(u, days=days)))
    how = str(how or "")
    if how == "key":
        return ("It does not reboot automatically, because its disk then waits for its LUKS password: they are "
                "finished at its next reboot.", False)
    if not how and systems.get(target).UPDATES in ("apt", "rpm-ostree"):
        how = "window"                  # (a machine that did not say: as kiwi-server sets those up)
    if how.startswith("window") and words:
        return ("It reboots in its maintenance window (%s) to finish them.%s" % (
            words, " Only when the Tang servers its disk is bound to answer then; else in a later window." if "rings" in how else ""),
                True)
    if systems.get(target).UPDATES == "zincati" and words:
        return "They are finished at its next reboot: its maintenance window reboots it for a new OS image only.", False
    return "It does not reboot automatically for them: they are finished at its next reboot.", False


def now_words(role, modules, how=""):
    """What restarting it now means, as Restart says it (power.what), without a command."""
    from . import power
    return " ".join(power.words("restart", master=role == "master", control="control" in (modules or []),
                                opens="by a person" if how == "key" else "by itself" if "rings" in str(how or "") else "",
                                ssh=True))


def offer(facts, name, target, updates, role="", modules=()):
    """What the page and the app show of a machine's firmware updates, or None when fwupd offers none:
    {list, names, count, only (the tokens to confirm), restart, needs_restart, window, now, ask, ask_now}."""
    found = [u for u in ((facts or {}).get("firmware") or []) if isinstance(u, dict) and u.get("to") and u.get("id")]
    if not found:
        return None
    how = (facts or {}).get("firmware_restart") or ""
    line = listed(found)
    needs = any(u.get("restart") for u in found)
    then, window = restart(target, updates, how) if needs else ("None of them needs a reboot.", False)
    now = now_words(role, modules, how)
    return {"list": line, "names": [u["name"] for u in found], "count": len(found), "only": tokens(found), "restart": then, "needs_restart": needs,
            "window": window, "now": now,
            "ask": "Install the firmware updates on %s? %s. %s" % (name, line, then),
            "ask_now": "Install the firmware updates on %s and reboot it now? %s. %s" % (name, line, now)}


def found_in(text):
    """(the updates LIST printed, as parse_line gives them; how it restarts; None, or "none" without fwupd)."""
    if "kiwi-firmware: none" in (text or ""):
        return [], "", "none"
    how = next((x.split(":", 1)[1].strip() for x in (text or "").splitlines() if x.startswith("kiwi-restart:")), "")
    return [u for u in (parse_line(x) for x in (text or "").splitlines() if not x.startswith("kiwi-")) if u], how, None


def chosen(found, only):
    """The updates of `found` the tokens name, or a KiwiError-worthy sentence when one of them is no longer
    offered as it was shown: (updates, None) or (None, why)."""
    wanted = [t for t in str(only or "").split(",") if t]
    by_id = {u["id"]: u for u in found}
    out, gone = [], []
    for t in wanted:
        u = by_id.get(t.split(":")[0])
        if u is None or token(u) != t:
            gone.append(t.split(":")[0][:8])
        else:
            out.append(u)
    if gone or not out:
        return None, gone
    return out, None


def results(text):
    """What install_script printed: [{id, rc, said}] in its order, and whether fwupd was there."""
    out, cur = [], None
    for line in (text or "").splitlines():
        if line.startswith("kiwi-firmware-device: "):
            cur = {"id": line.split(": ", 1)[1].strip(), "rc": None, "said": []}
            out.append(cur)
        elif line.startswith("kiwi-firmware: "):
            parts = line.split()
            if cur is not None and len(parts) == 3 and parts[1] == cur["id"] and parts[2].lstrip("-").isdigit():
                cur["rc"] = int(parts[2])
            cur = None
        elif cur is not None:
            cur["said"].append(line)
    return out, "kiwi-firmware: none" not in (text or "")


def outcome(name, updates, done, offered=None):
    """What the install came to, per update: {installed, nothing, refused, failed: [updates], words: [sentences],
    restart: whether an installed one needs a restart}. `done`: results(). `offered`: the device IDs fwupd still
    offers an update for afterwards (None: not asked); one it no longer offers is installed, whatever its own
    exit code said: fwupd updates the devices of a composite device together (the second says nothing to do)."""
    by_id = {r["id"]: r for r in done}
    out = {"installed": [], "nothing": [], "refused": [], "failed": [], "words": []}
    for u in updates:
        r = by_id.get(u["id"])
        said = "\n".join((r or {}).get("said") or [])
        if offered is not None and u["id"] not in offered:
            out["installed"].append(u)
        elif r is None or r["rc"] is None:
            out["failed"].append(dict(u, why="it did not say how it went"))
        elif r["rc"] == 0:
            out["installed"].append(u)
        elif r["rc"] == 2:
            out["nothing"].append(u)
        elif "permission denied" in said.lower():
            out["refused"].append(u)
        else:
            last = [x.strip() for x in said.splitlines() if x.strip()][-1:]
            out["failed"].append(dict(u, why=last[0] if last else "exit %d" % r["rc"]))
    out["restart"] = any(u.get("restart") for u in out["installed"])
    if out["installed"]:
        out["words"].append("%s: installed %s" % (name, listed(out["installed"])))
    if out["nothing"]:
        out["words"].append("%s: fwupd had nothing to install for %s" % (name, ", ".join(u["name"] for u in out["nothing"])))
    if out["refused"]:
        out["words"].append(REFUSED % (name, "the update of " + ", ".join(u["name"] for u in out["refused"])))
    for u in out["failed"]:
        out["words"].append("fwupd did not install %s on %s: %s" % (u["name"], name, u["why"]))
    return out


def porcelain(name, found, target, updates, how):
    """What `firmware --porcelain` prints: the updates with their tokens, and what restarts it once installed."""
    then, window = restart(target, updates, how)
    return json.dumps({"host": name, "updates": [dict(u, token=token(u)) for u in found], "restart": then,
                       "window": window})


def say_found(name, found, target, updates, how):
    if not found:
        util.say("%s: no firmware update" % name)
        return
    util.say("%s: %s: %s" % (name, util.count(len(found), "firmware update"), listed(found)))
    util.say(restart(target, updates, how)[0] if any(u["restart"] for u in found) else "None of them needs a reboot.")
