"""Not this time. The machine needs just the first opening it may take. The control node
also remembers when the person first asked, so another press cannot move the limit."""
import json
import os
import threading

from . import targets as systems
from . import util

LIMIT = 14 * 86400
MAX_AHEAD = 15 * 86400


def active(until, now):
    return type(until) is int and now < until <= now + MAX_AHEAD


def _live(record, now):
    return (isinstance(record, dict) and active(record.get("until"), now)
            and type(record.get("first")) is int and 0 < record["until"] - record["first"] <= LIMIT)


def held(fleet, name, now):
    """A control job in another process. Read only, even when the time has passed."""
    data = Skips(os.path.join(fleet.dir, "control"))._read()
    return _live(data.get(name), now)


def openings(updates, zone, now, record=None):
    """The next opening to take, and the one after it if a press can reach it.
    Count a window still open. Count local dates, including across clock changes."""
    from . import pieces
    window = pieces.window_of(updates)
    if window == "-":
        return None, None
    record = record or {}
    start = record.get("until", now)
    # (the window was moved since the press: the machine takes the rest of one that is open when the skip ends)
    times = sorted({max(int(a), record.get("until", 0)) for a, b in pieces._window_starts(window, start, zone, ahead=21) if b > start})
    if not times:
        return None, None
    limit = record.get("first", now) + LIMIT
    return times[0], times[1] if len(times) > 1 and times[1] <= limit else None


class Skips:
    """One control node. Serialize simultaneous presses and expiry with the write."""
    def __init__(self, folder):
        self.path = os.path.join(folder, "updates-skip.json")
        self.lock = threading.Lock()
        self.press = threading.Lock()       # (control.skip_updates: one person's press at a time)

    def _read(self):
        try:
            data = json.loads(util.read_text(self.path))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write(self, data):
        util.write_text(self.path, json.dumps(data, sort_keys=True) + "\n", 0o600)

    def _current(self, now):
        data = self._read()
        live = {n: r for n, r in data.items() if _live(r, now)}
        if live != data:
            self._write(live)
        return live

    def current(self, now):
        with self.lock:
            return self._current(now)

    def forget(self, name):
        with self.lock:
            data = self._read()
            if name in data:
                del data[name]
                self._write(data)

    def put(self, name, record):
        """Its record as it was before; None: it had none."""
        with self.lock:
            data = {n: r for n, r in self._read().items() if n != name}
            self._write(dict(data, **{name: record}) if record else data)

    def skip(self, host, now):
        with self.lock:
            data = self._current(now)
            old = data.get(host.name, {})
            opening, until = openings(host.updates(), host.cfg.get("timezone"), now, old)
            if opening is None:
                raise util.KiwiError("This machine has no maintenance window.")
            if until is None:
                raise util.KiwiError("Another window would take it past 14 days.")
            data[host.name] = {"first": old.get("first", int(now)), "until": until}
            self._write(data)
            return until


# Shared by the agent, window-restart.sh and the services started by timers. Read at
# most one short decimal line. Even a damaged file must never turn off updates.
CHECK = r'''
skip_file=${KIWI_AGENT_STATE:-/var/lib/kiwi-server/agent}/updates-skip
kiwi_skipped() (
    [ -f "$skip_file" ] || exit 1
    t=$(head -c 13 "$skip_file" 2>/dev/null | LC_ALL=C awk '
        NR != 1 || length > 11 || !/^[1-9][0-9]*$/ { exit 1 }
        { print $0 }
    ') || exit 1
    [ -n "$t" ] || exit 1
    now=$(date +%s) || exit 1
    [ "$now" -lt "$t" ] && [ "$t" -le $((now + 15 * 86400)) ] || exit 1
    echo "$t"
)
'''

# A timer's conditions are checked when the timer starts, not on each firing.
# Put this on the service, before the two masters ask for their turn. '+' reads
# the root-only file even for Zincati, ':' leaves shell variables to the shell.
CONDITION = "[Service]\nExecCondition=+:/bin/sh -c " + json.dumps(
    (CHECK + 'if kiwi_skipped >/dev/null; then exit 1; fi').replace("%", "%%")) + "\n"


def services(host):
    """The role's window step writes the conditions beside the units that are there."""
    units = ["/etc/systemd/system/kiwi-stack-update.service"]
    how = systems.get(host.target).UPDATES
    if how == "apt":
        units.append("/usr/lib/systemd/system/apt-daily-upgrade.service")
    elif how in ("zincati", "rpm-ostree"):
        units += ["/usr/lib/systemd/system/%s.service" % u for u in ("rpm-ostreed-automatic", "zincati")]
    return [("/etc/systemd/system/" + path.split("/")[-1] + ".d/05-kiwi-skip.conf", CONDITION, 0o644, "", path)
            for path in units]
