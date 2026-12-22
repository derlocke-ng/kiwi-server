"""The shape of what the control node keeps in its folder.

A release may write its folder in a way the release before cannot read: a state file in another form, a store sealed
anew. The control node's own update goes back to the image before when the newer page does not answer (cli.py,
kiwi-own-guard), and that image would then start on a folder a newer release had open for minutes. So the folder
carries a mark: a small number that a release raises only when it changes what an older release cannot read, written
by the release that changes it. The guard asks the image before which shape it reads before the update, and does not
go back to it under a folder with a later shape: the page stays on the newer release, and says why. The same release
built anew (the weekly build) has the same shape, and goes back freely.

Raise SHAPE in the same change that makes the folder unreadable for the release before, and say there what changed.
"""
import os

from . import util

SHAPE = 1           # 1: the folder as every release up to now reads it
MARK = "data-shape"         # in the control node's folder (control/)
SAID = "own-update.said"    # beside it: what the guard did, or why it did nothing, for the Audit log (one line)


def read(d):
    """The shape the folder `d` carries; 0 when it carries none (written before there was a mark)."""
    try:
        return int(util.read_text(os.path.join(d, MARK)).strip() or 0)
    except (OSError, ValueError):
        return 0


def keep(d):
    """The folder carries this release's shape from now on, never an earlier one than it has. (had, has)."""
    had = read(d)
    if had < SHAPE:
        util.write_text(os.path.join(d, MARK), "%d\n" % SHAPE, 0o600)
    return had, max(had, SHAPE)


def said(d):
    """What the guard of the own update left for the Audit log, taken away: a line, or ""."""
    path = os.path.join(d, SAID)
    try:
        text = util.read_text(path).strip()
        os.unlink(path)
    except OSError:
        return ""
    return " ".join(text.split())[:400]
