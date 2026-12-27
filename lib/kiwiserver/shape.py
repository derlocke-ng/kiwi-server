"""The shape of what the control node keeps in its folder.

A release may write its folder in a way the release before cannot read: a state file in another form, a store sealed
anew. The control node's own update goes back to the image before when the newer page does not answer (cli.py,
kiwi-own-guard), and that image would then start on a folder a newer release had open for minutes. So the folder
carries a mark: a small number that a release raises only when it changes what an older release cannot read, written
by the release that changes it, with that release's version beside it. The guard asks the image before which shape it
reads before the update, and does not go back to it under a folder with a later shape: the page stays on the newer
release, and says why. The same release built anew (the weekly build) has the same shape, and goes back freely. An apply
that would start an older page on such a folder is refused, with the release that is needed (cli.refuse_older_page).

Raise SHAPE in the same change that makes the folder unreadable for the release before, and say there what changed.
"""
import os
import re

from . import VERSION, util

SHAPE = 1           # 1: the folder as every release up to now reads it
MARK = "data-shape"         # in the control node's folder (control/)
SAID = "own-update.said"    # beside it: what the guard did, or why it did nothing, for the Audit log (a word of GUARD and a line)
# what the guard did, by the first word of what it left, as the Audit log and the machine's chip say it
GUARD = {"back": "went back", "unread": "cannot go back", "gone": "no earlier image"}


def parse(text):
    """(the shape, the release that wrote it or "") of a mark's text, "2 2.500.0"; (0, "") of anything else."""
    m = re.match(r"(\d{1,9})(?:\s+(\d+\.\d+\.\d+)\s*$|\s|$)", text or "")
    return (int(m.group(1)), m.group(2) or "") if m else (0, "")


def mark(d):
    """The mark in the folder `d`, one line; "" when it carries none (written before there was a mark)."""
    path = os.path.join(d, MARK)
    try:
        text = util.read_text(path).strip()
    except FileNotFoundError:
        if not os.path.islink(path):
            return ""
        raise util.KiwiError("cannot read %s" % path)
    except (OSError, ValueError) as e:
        raise util.KiwiError("cannot read %s: %s" % (path, e))
    return checked(text)


def checked(text):
    if not re.fullmatch(r"[0-9]{1,9}(?:[ \t]+[0-9]+\.[0-9]+\.[0-9]+)?", text):
        raise util.KiwiError("cannot read the control node's data-shape")
    return text


def read(d):
    """The shape the folder `d` carries; 0 when it carries none."""
    return parse(mark(d))[0]


def keep(d):
    """The folder carries this release's shape from now on, never an earlier one than it has. (had, has)."""
    had = read(d)
    if had < SHAPE:
        util.write_text(os.path.join(d, MARK), "%d %s\n" % (SHAPE, VERSION), 0o600)
    return had, max(had, SHAPE)


def unread(text, me):
    """Why the machine `me`, on this release, cannot read a folder whose mark is `text`; "" when it can. For the spare control
    node: while a network is updated the control node may run a newer release than its spare (takeover.py)."""
    has, wrote = parse(text)
    return "" if has <= SHAPE else "%s wrote it, and %s has %s, which cannot read it: update %s first" % (
        "kiwi-server " + wrote if wrote else "a newer kiwi-server", me or "this machine", VERSION, me or "it")


def said(d):
    """What the guard of the own update left for the Audit log, taken away: (what happened, a value of GUARD; its line),
    or ("", "")."""
    path = os.path.join(d, SAID)
    try:
        text = util.read_text(path).strip()
        os.unlink(path)
    except OSError:
        return "", ""
    word, _, line = " ".join(text.split()).partition(" ")
    return (GUARD[word], line[:400]) if word in GUARD else ("", "")
