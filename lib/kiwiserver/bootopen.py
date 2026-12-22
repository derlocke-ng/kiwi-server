"""Who opened a machine's disk at its start (backlog 255). The owner, 20 Dec 2026, after a machine came back on its own through
another one's Tang server: was that a TPM, or a Tang server he does not know? And one opened with its LUKS password over SSH
kept nothing of who sent it.

- **The boot system** keeps its SSH logins. Debian's and Armbian's dropbear has no log there: DROPBEAR gives it one, on a small
  RAM disk under /run, which the system that starts takes over. CoreOS's and uCore's journal goes on from the boot system's.
- **The machine** says it with its report (PROBE): when it started, how long its boot system ran, the logins in it (the key's
  fingerprint and the address, public both), and on CoreOS whether Clevis opened the disk. Debian's Clevis writes that to the
  screen only.
- **A Tang server** says when it opened a disk (its container's log names no machine): the one a machine is bound to that
  answered while that machine was starting is the one that opened it.
- **The control node** knows whose each key is (`resolve`), keeps it (Control.opened) and writes it into the audit log.
"""
import calendar
import re
import time

LOG = "/run/kiwi-boot/ssh"
LOG_KIB = 256               # the RAM disk of the log: whoever knocks at a waiting machine fills this and not /run
FULL = (LOG_KIB - 8) * 1024
SLACK = 60                  # seconds two machines' clocks may differ
OPEN_AT_END = 120           # a login that ended longer before the switch than this did not open the disk
ANSWERED = 30               # a Tang server's answer opens the disk within this; still closed then, someone else did
WAIT = 300                  # so long the control node waits for the report of the Tang server that opened it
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

# after facts.DISK ($kiwi_disk). The journal is searched once per start: its boot system's part does not change any more
PROBE = r"""# who opened its disk at this start (bootopen.py)
case $kiwi_disk in ram|none|"") ;; *)
    kv boot_took "$(( $(systemctl show -p UserspaceTimestampMonotonic --value 2>/dev/null | grep -x '[0-9][0-9]*' || echo 0) / 1000000 ))"
    if [ -s /run/kiwi-boot/ssh ]; then
        kv boot_log "dropbear $(stat -c %s /run/kiwi-boot/ssh) $(head -n 1 /run/kiwi-boot/ssh)"
        grep -aE 'Pubkey auth succeeded for|Exit \(root\)' /run/kiwi-boot/ssh | tail -n 20 | while IFS= read -r l; do kv boot_line "$l"; done
    elif mkdir -p /run/kiwi-server 2>/dev/null; then
        if [ ! -e /run/kiwi-server/boot-journal ]; then
            journalctl -b -q -o short-monotonic _RUNTIME_SCOPE=initrd 2>/dev/null | awk '
                NR == 1 { print "journal" }
                /Accepted publickey for root from|Disconnected from user root|Connection closed by .* port|Unlocked .* successfully/ { l[++n] = $0 }
                END { for (i = n > 20 ? n - 19 : 1; i <= n; i++) print l[i] }' > /run/kiwi-server/boot-journal.new 2>/dev/null \
                && mv /run/kiwi-server/boot-journal.new /run/kiwi-server/boot-journal
        fi
        if [ -s /run/kiwi-server/boot-journal ]; then
            kv boot_log "journal"
            tail -n +2 /run/kiwi-server/boot-journal | while IFS= read -r l; do kv boot_line "$l"; done
        fi
    fi ;;
esac
"""

# in the loop over its Tang servers' containers ($rt, $c): when each opened a disk in the last half hour
TANG = r"""        timeout 10 "$rt" logs -t --since 30m --tail 300 "$c" 2>&1 | awk '/POST \/rec\/.* => 200/ {print $1}' | tail -n 20 | while read -r t; do
            kv tang_opened "${c#k?-tang-} $(date -d "$t" +%s 2>/dev/null)"
        done
"""

_DROPBEAR_LINE = re.compile(r"^\[(\d+)\] ([A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d) (?:Pubkey auth succeeded for \S+ with \S+ key "
                            r"(SHA256:[A-Za-z0-9+/]{43}) from (\S+)|Exit \(root\))")
_JOURNAL_IN = re.compile(r"^\[ *(\d+)\.\d+\] .*Accepted publickey for root from (\S+) port (\d+) .*(SHA256:[A-Za-z0-9+/]{43})")
_JOURNAL_OUT = re.compile(r"^\[ *(\d+)\.\d+\] .*(?:Disconnected from user root|Connection closed by) .*port (\d+)")
_JOURNAL_CLEVIS = re.compile(r"^\[ *(\d+)\.\d+\] .*Unlocked .* successfully")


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
    """The same of a journal's lines, which have the seconds since its start (short-monotonic), and what Clevis said."""
    out = []
    for ln in lines:
        m = _JOURNAL_IN.match(ln)
        if m:
            out.append((int(m.group(1)), "in", m.group(3), m.group(4), _address(m.group(2) + ":0")))
            continue
        m = _JOURNAL_OUT.match(ln)
        if m:
            out.append((int(m.group(1)), "out", m.group(2), "", ""))
            continue
        m = _JOURNAL_CLEVIS.match(ln)
        if m:
            out.append((int(m.group(1)), "clevis", "", "", ""))
    return out


def boot_of(took, log, lines, uptime, local):
    """How a machine's disk was opened at its last start, as far as the machine itself knows: {at: when it started, took: the
    seconds its boot system ran, kept: whether that keeps its logins, clevis, opened, key, from}, or None. The times are by
    this computer's clock: `local` is when it received the report."""
    if not str(took or "").isdigit() or not uptime:
        return None
    took, began, p = int(took), int(local) - int(uptime), str(log or "").split()
    out = {"at": began, "took": took, "kept": bool(p), "clevis": False, "opened": None, "key": "", "from": ""}
    if not p:
        return out
    if p[0] == "dropbear":
        try:
            events = _dropbear(lines, (int(float(p[3])), int(p[4])))
        except (IndexError, ValueError):
            return dict(out, kept=False)
        full = p[1].isdigit() and int(p[1]) >= FULL        # (filled by someone: what came after is not in it)
    else:
        events, full = _journal(lines), False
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
    elif full:
        out["kept"] = False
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
    controller's own key `controller`, with one nobody here knows `stranger`}, or None while that is not known yet. how: tang, tpm,
    password (over SSH), console, unknown ("": its logins were not kept). `known`: keys(). `bound`: the Tang servers its disk is bound to; `answers`:
    [(machine, Tang server, when)] of every machine; `machines`: {address: machine}; `told`: (when, who) of an unlock the
    control node ran or was told of; `waited`: nothing more will come."""
    end = boot["at"] + boot["took"]
    kind, name = known.get(boot["key"]) or ("", "") if boot["key"] else ("", "")
    ssh = {"key": boot["key"], "from": boot["from"]} if boot["key"] else {}
    got = sorted((t, m, ring) for m, ring, t in answers if ring in bound and boot["at"] - SLACK <= t <= end + SLACK)
    enough = len({ring for _t, _m, ring in got}) >= max(1, threshold)
    if boot["clevis"] or kind == "tang" or (enough and (not boot["key"] or kind == "network" or boot["opened"] - got[-1][0] < ANSWERED)):
        at = boot["opened"] or (got[-1][0] if got else end)
        servers = sorted({m for _t, m, _r in got}) or ([name] if kind == "tang" else [])
        if servers:
            return dict(ssh, at=at, how="tang", by=servers)
        if tpm:
            return {"at": at, "how": "tpm", "by": []}
        return {"at": at, "how": "tang", "by": []} if waited else None
    if told and here(boot, told[0]):
        if bound and kind != "controller" and not waited:
            return None                         # (Unlock disk may have brought it a Tang server, which says so)
        return dict(ssh, at=int(told[0]), how="password", by=[told[1]])
    if boot["key"]:
        by = [name] if kind == "controller" else [(machines or {}).get(boot["from"])] if kind == "network" else []
        return dict(ssh, at=boot["opened"], how="password", by=[x for x in by if x],
                    **({"controller": name} if kind == "controller" else {} if kind else {"stranger": True}))
    if boot["kept"] and not bound and not tpm:
        return {"at": end, "how": "console", "by": []}
    if not waited:
        return None
    # (its boot system kept no logins, one from before this: nothing is said)
    return {"at": end, "how": "" if not boot["kept"] else "tpm" if tpm and not bound else "unknown", "by": []}


def here(boot, at):
    """Does an unlock run or told of at `at` belong to this start?"""
    return boot["at"] - SLACK <= at <= boot["at"] + boot["took"] + 2 * SLACK


def words(o):
    """(who, how) in words: the title of its line on the machine's page and what stands under it."""
    from .unlock import _either
    by, how = _either(o["by"], "and") if o.get("by") else "", o.get("how")
    if how == "tang":
        return ("Unlocked by %s" % by if by else "Unlocked automatically"), "Tang server%s" % ("s" if len(o.get("by") or ()) > 1 else "")
    if how == "tpm":
        return "Unlocked by its TPM", ""
    if how == "console":
        return "Unlocked at its console", "LUKS password"
    if how == "password":
        if o.get("stranger"):
            return "Unlocked over SSH", "Key not on record"
        return ("Unlocked by %s" % by if by else "Unlocked over SSH"), "LUKS password"
    return "Unlocked at boot", "By a Tang server or at its console"
