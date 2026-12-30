"""What restores a live master and what the next boot erases."""
import os

from .._recovery import rebuild_commands  # noqa: F401
from . import media


def watch_check(fleet, n, control):
    from ... import backup
    from ...recovery import _check
    from . import live
    timer = os.path.isfile(os.path.join(backup._user_units(), live._unit(fleet.path) + ".timer"))
    if control or timer:
        return _check("master-watch:" + n, True, ("%s in memory" % n, "Applied after each reboot"),
                      "%s runs in memory. After a reboot %s applies it automatically." % (n, "the control node" if control else "this controller's timer"))
    return _check("master-watch:" + n, False, ("%s in memory" % n, "Empty after a reboot until applied"),
                  "%s runs in memory. After a reboot it waits empty until it is applied, and nothing does that automatically." % n,
                  "A control node does it automatically: give one of your machines the control app.")


def after_reboot(names):
    return "%s runs in memory: after a reboot it is applied again automatically when a control node or a timer watches it." % names


def provider_steps(at):
    from ... import providers
    return ["Choose Install at %s for %s. %s" % (providers.get(p).name, h.name, rebuild_info(h)) for h, p in at]


def rebuild_info(host):
    return media.boot_words(media.disks(host)["scratch"])
