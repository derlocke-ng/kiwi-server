"""The control node updates itself first (the owner, 13 Dec 2026: "build the self-update first").

Update network runs on the control node, with the control node's own kiwi-server, and moves the control node
last. A fix to the update itself therefore never helped the update that would bring it: kiwi2's updates
stopped at crumble on a check fixed in 2.347.2 while damson still ran 2.347.0. Now, when a newer release
is out, Update network first updates the control node alone ("self-update"), hands the network's update
over in a file, and the control node that comes back on the newer release takes it and runs it, in the
same person's name. When no restart comes (the update brought the same release, or failed), the update
runs on this release after FALLBACK seconds, as it did before. Stopped by a person, it is not followed by anything.

The hand-over stays until its update has ended (research, 13 Dec 2026): an update started as the fallback
that the late restart then cut is started again on the newer release, a start that failed is tried at
the next tick, and one that was never started in time is said in the audit log, not dropped.
"""
import json
import os
import re
import urllib.request

from . import util

# the newest release (the org move, later: here)
RELEASES = "https://api.github.com/repos/derlocke-ng/kiwi-server/releases/latest"
HANDED = "handed-over.json"     # in the control node's folder: outlives its restart
VALID = 3600                    # seconds a hand-over waits for the restart that takes it
FALLBACK = 1200                 # after the self-update's job ended without a restart: the update runs on this release
# (the job ends when the node's detached apply has started, seconds in: the apply itself pulls the newer image and
# restarts the control page minutes later, so the fallback gives it twenty)


def version(s):
    """(major, minor, patch) of "2.347.2" or "v2.347.2", else None."""
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", str(s or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


def newer(this, other):
    """Is `other` a later release than `this`?"""
    a, b = version(this), version(other)
    return bool(a and b and b > a)


def newest(fetch=None, timeout=8):
    """The latest release's version ("2.347.2"), or "" when it cannot be asked: then nothing goes first."""
    try:
        if fetch is not None:
            data = fetch(RELEASES)
        else:
            req = urllib.request.Request(RELEASES, headers={"Accept": "application/vnd.github+json",
                                                            "User-Agent": "kiwi-server"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read()
        tag = json.loads(data).get("tag_name") or ""
    except (OSError, ValueError, AttributeError):
        return ""
    return tag.lstrip("v") if version(tag) else ""


def _path(d):
    return os.path.join(d, HANDED)


def read(d):
    try:
        got = json.loads(util.read_text(_path(d)))
        return got if isinstance(got, dict) else None
    except (OSError, ValueError):
        return None


def hand_over(d, user, frm, to, now):
    """The network's update, waiting for the control node's restart on the newer release."""
    util.write_text(_path(d), json.dumps({"user": user, "from": frm, "to": to, "at": now, "ended": None}), 0o600)


def ended(d, now):
    """The self-update's job ended: from now, FALLBACK seconds until the update runs without a restart."""
    got = read(d)
    if got is not None:
        got["ended"] = now
        util.write_text(_path(d), json.dumps(got), 0o600)


def started(d, job, this):
    """Its update runs as this job, on this release: taken when that job has ended (control._run). Named
    before the job starts, so that its end finds it; None: the start failed, the next tick tries again."""
    got = read(d)
    if got is not None:
        got.update(job=job, ran_on=this)
        util.write_text(_path(d), json.dumps(got), 0o600)


def due(d, this, now):
    """The hand-over to take now, or None: the control node runs a later release than the one that handed it
    over (`moved` True), or its self-update ended FALLBACK seconds ago without a restart (`moved` False). One
    whose update was started already is due again only on a later release than that one ran on: the restart
    came late and cut it. One never started within VALID + FALLBACK comes back as `expired` (a restart long
    after, for another reason, starts nothing; the caller says so and removes it)."""
    got = read(d)
    if got is None:
        return None
    if got.get("job"):
        if newer(got.get("ran_on"), this):
            return dict(got, moved=True)
        if now - float(got.get("at") or 0) > VALID + FALLBACK:
            done(d)             # its update ran (or was cut on the release it should run on): nothing more to do
        return None
    if now - float(got.get("at") or 0) > VALID + FALLBACK:
        return dict(got, expired=True, moved=False)
    if newer(got.get("from"), this):
        return dict(got, moved=True)
    if got.get("ended") and now - float(got["ended"]) >= FALLBACK:
        return dict(got, moved=False)
    return None


def done(d):
    try:
        os.remove(_path(d))
    except FileNotFoundError:
        pass
