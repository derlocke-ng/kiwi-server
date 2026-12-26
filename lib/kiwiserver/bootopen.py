"""Who opened a machine's disk at its start (backlog 255). The owner, 20 Dec 2026, after a machine came back on its own through
another one's Tang server: was that a TPM, or a Tang server he does not know? And one opened with its LUKS password over SSH
kept nothing of who sent it.

- **The boot system** keeps its SSH logins, and that Clevis opened the disk. Debian's and Armbian's dropbear has no log there:
  DROPBEAR gives it one, on a small RAM disk under /run, which the system that starts takes over; Clevis says it on the
  screen only, if at all: CLEVIS_HOOK keeps when it gave the disk its key. CoreOS's and uCore's journal goes on from the boot system's.
- **The machine** says it with its report (PROBE): when it started, how long its boot system ran, the logins in it (the key's
  fingerprint and the address, public both), and when Clevis opened the disk. It is the machine's own word: root on it can
  report anything.
- **A Tang server** says when it answered (its container's log names no machine). Anyone who reaches it can ask: its log says
  which one it was once the machine has said that Clevis opened the disk, and nothing by itself.
- **The control node** knows whose each key is (`resolve`), keeps it (Control.opened) and writes it into the audit log.

Whoever reaches the boot system's SSH port writes into its log without a key: names, versions, as many lines as he likes. So a
line counts by who wrote it and from its first character, and a log that was filled is said (`full`), not passed over.
"""
import calendar
import contextlib
import json
import re
import time

LOG = "/run/kiwi-boot/ssh"
LOG_KIB = 256               # the RAM disk of the log: whoever knocks at a waiting machine fills this and not /run
FULL = (LOG_KIB - 8) * 1024
OPENED = "/run/kiwi-opened"     # Debian: Clevis's word, not on that RAM disk
SLACK = 60                  # seconds two machines' clocks may differ
OPEN_AT_END = 120           # a login that ended longer before the switch than this did not open the disk
ANSWERED = (-30, 15)        # a Tang server's answer, seconds from Clevis's word that the disk is open (its clock's error in it)
FILLED = "SSH log was full"      # (words)
UNKNOWN_KEY = "SSH key not on record"
WAIT = 300                  # so long the control node waits for the report of the Tang server that opened it
SELF_WAIT = 130             # ...with Self-unlock on at that start: two reports, then it was its TPM
MOST = 20                   # logins and answers read at most

# In dropbear.conf, which the boot system's scripts read as shell, twice: before dropbear starts, and when it is stopped (the
# directory is there then). Nothing here may keep dropbear from starting: each step is tried on its own, and without the
# log it starts as it did. No single quote in it (PREPARE_DROPBEAR writes it as '…').
DROPBEAR = r"""# who logs in here, for the audit log: in memory only, and the system that starts takes it over (kiwi-server)
if mkdir -m 0700 /run/kiwi-boot 2>/dev/null \
    && mount -t tmpfs -o nodev,noexec,nosuid,size=%dk,mode=0700 tmpfs /run/kiwi-boot 2>/dev/null \
    && ( read -r up rest < /proc/uptime && echo "start $up $(date +%%s)" >> %s ) 2>/dev/null; then
    DROPBEAR_OPTIONS="$DROPBEAR_OPTIONS -E"; exec 2>> %s
fi""" % (LOG_KIB, LOG, LOG)

# A hook of initramfs-tools: in the boot system's copy of Clevis's script (clevis-initramfs, scripts/local-top/clevis) the line
# that hands Clevis's key to the disk keeps the uptime. Not the line that says "Unlocked … with clevis": Debian 12's and 13's
# script never comes to it with a LUKS2 disk (its `return 0` ends a pipe's subshell only, then follows `return 1`), and a disk
# its Tang server had opened was told as "Unlocked at its console" (24 Dec 2026). While askpass waits (its FIFO is there): a key
# that comes after the LUKS password was typed opened nothing. The word "kept" in it from the start: then no word is a word too.
# A script with another text stays as it is: it opens the disk, and nothing here may come between
CLEVIS_HOOK = r"""#!/bin/sh
# kiwi-server: when Clevis gave the disk its key, for the system that starts (who unlocked it, for the audit log)
[ "$1" = prereqs ] && exit 0
f="$DESTDIR/scripts/local-top/clevis"
gives='^ *echo -n "${[a-z]*}" >"${*PASSFIFO}*"$'
starts='^clevisloop &$'
grep -q "$gives" "$f" 2>/dev/null && grep -q "$starts" "$f" || exit 0
sed -i -e "s|$gives|kiwi_asks=; [ ! -p \"\$PASSFIFO\" ] \|\| kiwi_asks=1; & \&\& [ -n \"\$kiwi_asks\" ] \&\& (read -r up _ < /proc/uptime \&\& echo \"\$up\" >> OPENED) 2>/dev/null|" \
    -e "s|$starts|(umask 077; echo kept > OPENED) 2>/dev/null; &|" "$f"
exit 0
""".replace("OPENED", OPENED)

# after facts.DISK ($kiwi_disk). The journal is searched once per start: its boot system's part does not change any more. Of the
# journal, by its own fields: what root's sshd wrote, Clevis's unit, and journald's word that it left messages out (its
# MESSAGE_ID); of these the ones that begin as they must, and of a login's process its end. A quote inside a text is \", so
# "KEY": is found only where a field begins
PROBE = r"""# who opened its disk at this start (bootopen.py)
case $kiwi_disk in ram|none|"") ;; *)
    kv boot_took "$(( $(systemctl show -p UserspaceTimestampMonotonic --value 2>/dev/null | grep -x '[0-9][0-9]*' || echo 0) / 1000000 ))"
    if [ -s OPENED ]; then kv boot_clevis "$(head -n 8 OPENED | tr '\n' ' ')"; fi
    if [ -s /run/kiwi-boot/ssh ]; then
        kv boot_log "dropbear $(stat -c %s /run/kiwi-boot/ssh) $(head -n 1 /run/kiwi-boot/ssh)"
        grep -aE '^\[[0-9]+\] [A-Z][a-z][a-z] [ 0-9][0-9] [0-9:]{8} (Pubkey auth succeeded for|Exit \(root\))' /run/kiwi-boot/ssh | tail -n 20 \
            | while IFS= read -r l; do kv boot_line "$l"; done
    elif mkdir -p /run/kiwi-server 2>/dev/null; then
        if [ ! -e /run/kiwi-server/boot-journal ] && journalctl -b -q --no-pager -o cat -n 1 _RUNTIME_SCOPE=initrd 2>/dev/null | grep -q .; then
            journalctl -b -q --no-pager -o json --output-fields=MESSAGE,_PID,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT \
                _RUNTIME_SCOPE=initrd _UID=0 SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session \
                + _RUNTIME_SCOPE=initrd _UID=0 _SYSTEMD_UNIT=clevis-luks-askpass.service \
                + _RUNTIME_SCOPE=initrd _TRANSPORT=driver MESSAGE_ID=a596d6fe7bfa4994828e72309e95d61e 2>/dev/null | awk '
                function f(k) { return match($0, "\"" k "\" *: *\"([^\"\\\\]|\\\\.)*\"") ? substr($0, RSTART, RLENGTH) : "\"" k "\":\"\"" }
                function says(what) { return m ~ ("^\"MESSAGE\" *: *\"(" what ")") }
                { m = f("MESSAGE"); p = f("_PID"); s = f("SYSLOG_IDENTIFIER") }
                s ~ /"systemd-journald"$/ { if (says("Suppressed ")) full = 1; next }
                says("Accepted publickey for root from ") { came[p] = 1 }
                says("Accepted publickey for root from |Unlocked /dev/") \
                    || (p in came && says("Disconnected from |Connection closed by |Connection reset by |Timeout, client not responding ")) {
                    l[++n] = "{" f("__MONOTONIC_TIMESTAMP") "," p "," s "," f("_SYSTEMD_UNIT") "," m "}"
                }
                END { print "journal" (full ? " full" : ""); for (i = n > 20 ? n - 19 : 1; i <= n; i++) print l[i] }' > /run/kiwi-server/boot-journal.new 2>/dev/null \
                && mv /run/kiwi-server/boot-journal.new /run/kiwi-server/boot-journal
        fi
        if [ -s /run/kiwi-server/boot-journal ]; then
            kv boot_log "$(head -n 1 /run/kiwi-server/boot-journal)"
            tail -n +2 /run/kiwi-server/boot-journal | while IFS= read -r l; do kv boot_line "$l"; done
        fi
    fi ;;
esac
""".replace("OPENED", OPENED)

# in the loop over its Tang servers' containers ($rt, $c): when each opened a disk in the last half hour
# Every answer 200 that is not an advertisement's: tangd's request and its answer stand on lines of their own when jose's
# errors or another request cut them (the lab, 25 Dec 2026), and each line has its time (-t). Whose request it was the log
# cannot say: the machine's own word decides that (resolve)
TANG = r"""        timeout 10 "$rt" logs -t --since 30m --tail 300 "$c" 2>&1 | awk '/=> 200/ && !/GET \/adv/ {print $1}' | tail -n 20 | while read -r t; do
            kv tang_opened "${c#k?-tang-} $(date -d "$t" +%s 2>/dev/null)"
        done
"""

_DROPBEAR_LINE = re.compile(r"^\[(\d+)\] ([A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d) (?:Pubkey auth succeeded for \S+ with \S+ key "
                            r"(SHA256:[A-Za-z0-9+/]{43}) from (\S+)|Exit \(root\))")
_ACCEPTED = re.compile(r"Accepted publickey for root from (\S+) port \d+ .*?\b(SHA256:[A-Za-z0-9+/]{43})(?: |$)")
_CLEVIS_UNIT = "clevis-luks-askpass.service"


def _address(text):
    """The address of a login, without its port; "" for one that came through a tunnel of the machine's own."""
    a = str(text or "").rpartition(":")[0] if ":" in str(text or "") else str(text or "")
    a = a.strip("[]")
    a = a[7:] if a.startswith("::ffff:") else a
    return "" if not re.fullmatch(r"[0-9A-Fa-f.:]{2,45}", a) or a == "::1" or a.startswith("127.") else a


def _dropbear(lines, start):
    """[(seconds after its start, what, who, key, address)] of dropbear's log. Its lines have no year and are in UTC, by the
    clock the boot system had: `start` is that clock and the uptime when the log began."""
    up, epoch = start
    out = []
    for ln in lines:
        m = _DROPBEAR_LINE.match(ln)
        if not m:
            continue
        year, best = time.gmtime(epoch).tm_year, None
        for y in (year, year + 1):              # (a machine that waits over New Year)
            try:
                t = calendar.timegm(time.strptime("%d %s" % (y, " ".join(m.group(2).split())), "%Y %b %d %H:%M:%S"))
            except ValueError:
                continue
            if t >= epoch - 86400:
                best = t
                break
        if best is not None:
            out.append((max(0, best - epoch + up), "in" if m.group(3) else "out", m.group(1), m.group(3) or "", _address(m.group(4))))
    return out


def _journal(lines):
    """The same of a journal's entries (one JSON object a line), and what Clevis said. By the journal's own fields and from the
    first character of a message: sshd writes the name of a refused login into its messages, whatever is in it."""
    out = []
    for ln in lines:
        try:
            e = json.loads(ln)
            at, pid, by, says = int(e["__MONOTONIC_TIMESTAMP"]) // 10 ** 6, str(e["_PID"]), e.get("SYSLOG_IDENTIFIER"), str(e["MESSAGE"])
        except (ValueError, TypeError, KeyError):
            continue
        if e.get("_SYSTEMD_UNIT") == _CLEVIS_UNIT:
            if re.match(r"Unlocked /dev/\S+ .*successfully$", says):
                out.append((at, "clevis", "", "", ""))
        elif by in ("sshd", "sshd-session"):
            m = _ACCEPTED.match(says)
            if m:
                out.append((at, "in", pid, m.group(2), _address(m.group(1) + ":0")))
            elif re.match(r"Disconnected from |Connection (?:closed|reset) by |Timeout, client not responding ", says):
                out.append((at, "out", pid, "", ""))
    return out


def boot_of(took, log, lines, clevis, uptime, local):
    """How a machine's disk was opened at its last start, as far as the machine itself knows: {at: when it started, took: the
    seconds its boot system ran, kept: whether that keeps its logins, full: whether some may be missing (someone filled the
    log), sure: whether it keeps what Clevis says, clevis, opened, key, from}, or None. The times are by this computer's clock:
    `local` is when it received the report."""
    if not str(took or "").isdigit() or not uptime:
        return None
    took, began, p, word = int(took), int(local) - int(uptime), str(log or "").split(), str(clevis or "").split()
    out = {"at": began, "took": took, "kept": bool(p), "full": False, "sure": word[:1] == ["kept"], "clevis": False, "opened": None,
           "key": "", "from": ""}
    events = []
    if p[:1] == ["dropbear"]:
        try:
            events = _dropbear(lines, (int(float(p[3])), int(p[4])))
            out["full"] = int(p[1]) >= FULL
        except (IndexError, ValueError):
            out["kept"] = False
    elif p:
        events = _journal(lines)
        out.update(full="full" in p, sure=True)
    if out["sure"] and word[1:]:
        with contextlib.suppress(ValueError):
            events.append((int(float(word[-1])), "clevis", "", "", ""))
    login = None
    for i, (at, what, who, key, address) in enumerate(events):
        if what == "clevis":
            out.update(clevis=True, opened=began + min(max(at, 0), took))
        elif what == "in":
            ended = next((a for a, w, x, _k, _f in events[i + 1:] if w == "out" and x == who), None)
            if ended is None or ended >= took - OPEN_AT_END:
                login = (at, key, address)
    if login:
        out.update({"key": login[1], "from": login[2]})
        if not out["clevis"]:
            out["opened"] = began + min(max(login[0], 0), took)
    return out


def keys(fleet):
    """{fingerprint: (whose, name)} of the keys the boot systems know: the network's own, one per machine that brings its Tang
    server to others, one per controller. Reads what is there and makes none."""
    import os
    from . import unlock, util
    out = {}

    def add(public, kind, name=""):
        try:
            out[unlock.ssh_fingerprint(public)] = (kind, name)
        except (ValueError, IndexError):
            pass
    for kind, name, rel in [("network", "", "secrets/unlock_ed25519.pub")] + \
            [("tang", h, "secrets/openers/%s_ed25519.pub" % h) for h in sorted(fleet.hosts)]:
        path = fleet.resolve_path(rel)
        if os.path.isfile(path):
            add(util.read_text(path), kind, name)
    for name, public in unlock.controller_keys(fleet).items():
        add(public, "controller", name)
    return out


def resolve(boot, known, bound=(), threshold=1, tpm=False, answers=(), machines=None, told=None, waited=False):
    """Who opened it: {at, how, by, with an SSH login key and from, with a
    controller's own key `controller`, with one nobody here knows `stranger`, with logins missing `full`}, or None while that is
    not known yet. The last two whoever opened it: a login with a key nobody knows is said also where a Tang server or a
    person did. how: tang, tpm, password (over SSH), console, full (a login may be missing), unknown ("": its logins were
    not kept). `known`: keys(). `bound`: the Tang servers its disk is bound to; `answers`: [(machine, Tang server, when)] of
    every machine; `machines`: {address: machine}; `told`: (when, who) of an unlock the control node ran or was told of;
    `waited`: nothing more will come. That it was a Tang server is the machine's own word (Clevis's): the servers' logs say
    only which one, since anyone can ask them."""
    end = boot["at"] + boot["took"]
    kind, name = known.get(boot["key"]) or ("", "") if boot["key"] else ("", "")
    ssh = {"key": boot["key"], "from": boot["from"]} if boot["key"] else {}
    if boot["key"] and not kind:
        ssh["stranger"] = True
    if boot["full"]:
        ssh["full"] = True
    if boot["clevis"]:
        got = {(m, ring) for m, ring, t in answers if ring in bound and ANSWERED[0] <= t - boot["opened"] <= ANSWERED[1]}
        own = [name] if kind == "tang" else []          # (it logged in to bring its Tang server along)
        if bound and not waited and len({ring for _m, ring in got}) < max(1, threshold - len(own)) and not (own and threshold <= 1):
            return None                                 # (another one's report is still to come)
        servers = sorted({m for m, _ring in got}) or own
        if tpm and (not servers or len({ring for _m, ring in got}) + len(own) < threshold):      # (too few answered: not them)
            return dict(ssh, at=boot["opened"], how="tpm", by=[])
        return dict(ssh, at=boot["opened"], how="tang", by=servers)
    if told and here(boot, told[0]):
        return dict(ssh, at=int(told[0]), how="password", by=[told[1]])
    if boot["key"]:
        by = [name] if kind == "controller" else [(machines or {}).get(boot["from"])] if kind == "network" else []
        return dict(ssh, at=boot["opened"], how="password", by=[x for x in by if x],
                    **({"controller": name} if kind == "controller" else {}))
    if boot["full"]:
        return dict(ssh, at=end, how="full", by=[])
    if boot["kept"] and (boot["sure"] or not (bound or tpm)):
        return {"at": end, "how": "console", "by": []}
    return {"at": end, "how": "" if not boot["kept"] else "unknown", "by": []}


def here(boot, at):
    """Does an unlock run or told of at `at` belong to this start?"""
    return boot["at"] - SLACK <= at <= boot["at"] + boot["took"] + 2 * SLACK


def words(o):
    """(who, how) in words: the title of its line on the machine's page and what stands under it."""
    from .unlock import _either
    by, how = _either(o["by"], "and") if o.get("by") else "", o.get("how")

    def also(*said):
        return " · ".join([x for x in said if x] + ([UNKNOWN_KEY] if o.get("stranger") else []) + ([FILLED] if o.get("full") else []))
    if how == "tang":
        return ("Unlocked by %s" % by if by else "Unlocked automatically"), also("Tang server%s" % ("s" if len(o.get("by") or ()) > 1 else ""))
    if how == "tpm":
        return "Unlocked itself (TPM)", also()
    if how == "console":
        return "Unlocked at its console", "LUKS password"
    if how == "full":
        return "Unlocked at boot", FILLED
    if how == "password":
        return "Unlocked by %s" % by if by else "Unlocked over SSH", also("LUKS password")
    return "Unlocked at boot", "By a Tang server or at its console" if how == "unknown" else ""


def clock(at, now=None):
    """(when it was, is that today?) in the network's time zone: 08:29, or 20 Dec 08:29."""
    from . import util
    today = util.at(at, "%Y-%m-%d") == util.at(now or time.time(), "%Y-%m-%d")
    return util.at(at, "%H:%M" if today else "%d %b %H:%M"), today


def told(o, since, now=None):
    """Who opened its disk, for the message that says a machine is reachable again: "Unlocked by crumble at 08:29", with
    what is wrong with it; "" where that is not known, or was before it went (`since`)."""
    if not o or not o.get("at") or o.get("how") in (None, "", "unknown") or o["at"] < since - SLACK:
        return ""
    when, today = clock(o["at"], now)
    wrong = [x for x, y in ((UNKNOWN_KEY, "stranger"), (FILLED, "full")) if o.get(y)]
    return "%s%s%s%s" % (words(o)[0], " at " if today else ", ", when, " (%s)" % ", ".join(wrong) if wrong else "")
