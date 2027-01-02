"""Switch a machine off or restart it (the owner, 19 Nov 2026: "we should have a shutdown button"),
from the terminal, the control page and the app; `wake` is the way back on. Before, it says in
words what that means for this machine: the master takes the VPN with it, a disk without rings
waits for its key, a machine without Wake-on-LAN comes back only by hand.
"""
import os
import shlex

from . import remote, selfunlock, unlock, util, wake as wakemod
from .util import KiwiError

ACTIONS = ("off", "restart")


def words(action, master=False, control=False, opens="", ssh=False, wake=None, rented=False, self_unlock=False, unlocking=False, sends=False, switch=False, skip=False):
    """[sentences]: what switching a machine off or restarting it means, for every surface (the terminal, the page,
    Kiwi Server, Kiwi) and without a command. `opens`: unlock._way. The research of 13 Dec 2026: the page said "back
    by itself" for every machine, also one whose disk then waits for its LUKS password, and for the control node's own
    machine, whose page (the only place with Unlock disk) goes with it. `wake`: wake.able's word on Power on, promised only
    where it has worked (27 Dec 2026: "Power on starts it again" stood before the first Power off of a board that no packet
    woke). `self_unlock`: its TPM unlocks its disk. `sends`: a person's Reboot as the
    control node's job, which sends the LUKS password (a restart that a computer does itself leaves that to a person). `switch`: the
    question has the switch Unlock it too (ui.UNLOCK_SWITCH), so its sentence has to be true with the switch off too.
    `skip`: its Tang servers answer only after a person's word (At boot), and this reboot does not give it."""
    if action not in ACTIONS:
        raise KiwiError("off or restart")
    if self_unlock:
        opens = "its TPM"
    person = str(opens).startswith("by a person")
    held = opens == "by itself" and action == "restart" and (switch or skip)        # (it waits too, for Unlock disk)
    out = ["It shuts down and stays off."] if action == "off" else \
        ["It is away for a few minutes." if person or held else "It is away for a few minutes, then back by itself."]
    if master:
        out.append("It is the master: the VPN and everything reached through it stop until it is back.")
    if control:
        out.append("It runs the control page: the page is away until it is back.")
    if person and not unlocking:
        when = "When it starts again, its" if action == "off" else "Its"
        if switch and action == "restart":
            out.append("%s disk waits for its LUKS password: Unlock it too sends it." % when)
        elif sends and action == "restart" and not control:
            out.append("%s disk waits for its LUKS password: the control node sends it." % when)
        elif ssh and control:       # its page is the one that is away: the unlock kit sends it, or its screen
            out.append("%s disk waits for its LUKS password: Kiwi or Kiwi Server sends it, or type it at its screen." % when)
        elif ssh:
            out.append("%s disk waits for its LUKS password: Unlock disk on its page sends it." % when)
        else:
            out.append("%s disk waits for its LUKS password, typed at its screen." % when)
    elif self_unlock:
        out.append("Its TPM unlocks its disk, once. " + selfunlock.THEFT)
    elif held:
        out.append("Its disk waits for Unlock disk%s." % (": Unlock it too does that" if switch else ""))
    elif opens == "by itself" and action == "restart":
        out.append("Its disk unlocks by its Tang servers, when enough of them answer.")
    elif opens == "in RAM" and action == "restart":
        out.append("It starts empty, and the control node sets it up again by itself.")
    if action == "off":
        wake = wake or {}
        if wake.get("can") and wake.get("woken") and not wake.get("failed"):
            out.append("Power on starts it again (Wake-on-LAN), as on %s." % wake["woken"])
        elif wake.get("can") and not rented:
            out.append("Power on %s: %s." % ("did not work on %s" % wake["failed"] if wake.get("failed") else "has not worked for it yet",
                                             wakemod.BY_HAND))
        elif master or rented:
            out.append("Start it again at its hosting provider.")
        else:
            out.append("Only someone at the machine can power it on again.")
    return out


# the question before Reboot for several machines: the terminal's, the app's and the page's (its script fills them in)
ONE = "%s: away for a few minutes."
EACH = "%s: one after the other, the next when the one before is back."
WAITS = "LUKS password needed after the reboot: %s."
CONTROL = "The control page is away for a few minutes at the end."


def several(names, waits=(), control=False):
    """What rebooting these machines means, in a few words. `waits`: those whose disk opens only when someone unlocks it."""
    return " ".join([(EACH if len(names) > 1 else ONE) % ", ".join(names)]
                    + ([WAITS % ", ".join(waits)] if waits else []) + ([CONTROL] if control else []))


def what(host, roles, action, self_unlock=False, unlocking=False, sends=False, switch=False, skip=False):
    """[sentences]: what switching this machine off or restarting it means."""
    if action not in ACTIONS:
        raise KiwiError("off or restart")
    role = roles.get(host.role)
    return words(action, master=role is not None and role.node_type == "master",
                 control="control" in (host.modules or []) or os.environ.get("KIWI_CONTROL_HOST") == host.name,
                 opens=unlock._way(host), ssh=bool((host.cfg.get("unlock") or {}).get("ssh")) and unlock.takes_password(host), unlocking=unlocking, sends=sends, switch=switch, skip=skip,
                 wake=wakemod.able(host, wakemod.known(host.fleet).get(host.name)), rented=bool(host.provider()), self_unlock=self_unlock)


# the reason first, for the machine's last report (machineagent.py): the control node then knows the
# silence that follows was asked for
GOING_DOWN = "mkdir -p /run/kiwi-server && echo %s > /run/kiwi-server/going-down; "
DO = {"off": "systemctl poweroff --no-block", "restart": "systemctl reboot --no-block"}
RESULT = " || { rm -f /run/kiwi-server/going-down; exit 1; }; echo ok"
SCRIPT = {"off": GOING_DOWN % "'switched off by kiwi-server power'" + DO["off"],
          "restart": GOING_DOWN % "'restarted by kiwi-server power'" + DO["restart"]}


def run(host, action, ssh=None, runner=None, why=None):
    """Tell the machine; the connection may end with it. `why`: the reason its last report gives, when it
    is not this command's own (firmware updates installed, say)."""
    go = runner or remote.run
    tgt = remote.reach(host, ssh)
    script = GOING_DOWN % shlex.quote(why) + DO[action] if why else SCRIPT[action]
    from . import careful, targets
    if action == "restart":
        careful.send_restart(go, tgt, targets.restart_now(host, manual=True) + script + RESULT)
    else:
        try:
            go(tgt, script + RESULT)
        except KiwiError as e:
            if "255" not in str(e) and "closed" not in str(e).lower():
                raise
    util.say("%s: %s" % (host.name, "switching off" if action == "off" else "restarting"))
