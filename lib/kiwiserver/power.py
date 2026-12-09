"""Switch a machine off or restart it (the owner, 19 Nov 2026: "we should have a shutdown button"),
from the terminal, the control page and the app; `wake` is the way back on. Before, it says in
words what that means for this machine: the master takes the VPN with it, a disk without rings
waits for its key, a machine without Wake-on-LAN comes back only by hand.
"""
import os
import shlex

from . import remote, unlock, util
from .util import KiwiError

ACTIONS = ("off", "restart")


def what(host, roles, action):
    """[sentences]: what switching this machine off or restarting it means."""
    if action not in ACTIONS:
        raise KiwiError("off or restart")
    role = roles.get(host.role)
    master = role is not None and role.node_type == "master"
    control = "control" in (host.modules or []) or os.environ.get("KIWI_CONTROL_HOST") == host.name
    out = []
    if action == "off":
        out.append("%s shuts down and stays off." % host.name)
    else:
        out.append("%s reboots: unreachable for a few minutes, then back automatically." % host.name)
    if master:
        out.append("It is the master: the VPN and everything reached through it stop until it is back.")
    if control:
        out.append("It runs the control page: the page goes away until it is back.")
    way = unlock._way(host)
    if way == "by a person":
        out.append("Its disk unlocks only with its LUKS password: at boot it waits (kiwi-server unlock … --manual, or Unlock disk on its page).")
    elif way == "by itself" and action == "restart":
        out.append("Its disk unlocks automatically at boot if enough of its Tang servers answer.")
    if action == "off":
        if (host.cfg.get("network") or {}).get("wol"):
            out.append("Wake-on-LAN starts it again (Wake it, or kiwi-server wake).")
        elif master or (host.cfg.get("vps") or {}).get("provider"):
            out.append("Start it again at its hosting provider.")
        else:
            out.append("Only someone at the machine can power it on again.")
    return out


# the reason first, for the machine's last report (machineagent.py): the control node then knows the
# silence that follows was asked for
GOING_DOWN = "mkdir -p /run/kiwi-server && echo %s > /run/kiwi-server/going-down; "
DO = {"off": "systemctl poweroff --no-block", "restart": "systemctl reboot --no-block"}
SCRIPT = {"off": GOING_DOWN % "'switched off by kiwi-server power'" + DO["off"],
          "restart": GOING_DOWN % "'restarted by kiwi-server power'" + DO["restart"]}


def run(host, action, ssh=None, runner=None, why=None):
    """Tell the machine; the connection may end with it. `why`: the reason its last report gives, when it
    is not this command's own (firmware updates installed, say)."""
    go = runner or remote.run
    tgt = remote.reach(host, ssh)
    script = GOING_DOWN % shlex.quote(why) + DO[action] if why else SCRIPT[action]
    try:
        go(tgt, script + "; echo ok")
    except KiwiError as e:
        if "255" not in str(e) and "closed" not in str(e).lower():
            raise
    util.say("%s: %s" % (host.name, "switching off" if action == "off" else "restarting"))
