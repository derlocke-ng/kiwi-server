"""One History: what was done to the machines and what they did, as one list (the app and the
control page show the same).

Three sources said much the same thing three times (the owner, 23 Nov 2026: "logging kinda twice
in the UI and both suck"): the machine's own journal (`kiwi-server history`), the control node's
tasks and its log of who did what. Here they become one entry each, newest first, by day:

    {time, ts, what, who, kind, state, detail, job}

kind: change (an apply, a move, a restore …), update, backup, runbook, start, task.
state: ok, failed, running, waiting, or "" when nothing ends (a start).
"""
import re
import time
from datetime import datetime, timedelta

from . import auditwords, util

# what the control node's actions are called, as the page and the app say them (done, not doing)
VERBS = {"admin-login": "Admin login changed", "peer-remove": "Removed a VPN peer from", "disk unlocked": "Unlocked the disk", "disk password refused": "LUKS password refused at boot",
         "boot key differs": "Boot system with another SSH key: nothing sent", "restarted unasked": "Restarted, not planned", "login": "Login", "login failed": "Login failed", "opened the secret store": "Store opened", "status": "Checked", "plan": "Previewed", "apply": "Applied", "check": "Checked the names",
         "backup": "Backed up the network", "watch": "Checked for rebooted masters", "save": "Backed up",
         "update": "Updated", "self-update": "Updated the control node", "vps-restart": "Restarted at its hosting provider", "vps-snapshot": "Took a server snapshot of", "boot-keys": "Wrote the boot systems' SSH keys", "address-allow": "Allowed a new address for the unlock of", "boot-key-accept": "Accepted a new boot key of", "router": "Set up the router",
         "rotate-ca": "CA rotation", "rotate-wireguard": "WireGuard key rotation of a master",
         "vps-revert": "Put back a server snapshot of", "vps-rescue": "Switched the rescue system of", "rotate": "Rotated the SSH keys", "setup": "Set up", "build": "Made the install media", "desk-build": "Made the install media", "desk-joined": "Removed the one-time VPN key of",
         "restore": "Restored data", "unlock": "Unlocked", "remove": "Removed", "remove-erase": "Erased and removed", "rotate-seed": "Rotated the service secrets",
         "tell-test": "Sent a test notification", "start-new": "Backed up without restoring", "start-anyway": "Started without all of its data on", "backup-to": "Set where backups go:", "prune": "Removed old backups",
         "doctor": "Checked the tools of the control node", "adopt": "Adopted", "adopt-debian": "Adopted", "service": "Restarted, stopped or started a container, or chose its image",
         "reboot": "Rebooted", "poweroff": "Powered off", "firmware": "Installed firmware updates",
         "firmware-now": "Installed firmware updates and rebooted", "wake": "Powered on", "move": "Moved an app", "move-gone": "Moved an app from an unreachable machine", "switch": "Switched over to a warm standby",
         "switch-gone": "Started an app on its warm standby",
         "old-data": "Removed old data", "remove-left": "Removed old app folders from",
         "mtu": "Measured the MTU", "mtu-write": "Wrote the MTU found", "rotate-luks": "Gave a new LUKS password to", "rotate-ring": "Rotated the Tang keys of a Tang server",
         "rotate-machine-key": "Rotated the machines' WireGuard keys",
         "ring-off": "Turned a Tang server off:", "ring-on": "Turned a Tang server on:",
         "ring-public": "Made a Tang server publicly available:", "ring-private": "Ended the public access to a Tang server:",
         "unlock-away": "Set the unlock away from home of",
         "nbde-tang": "Set up network unlock", "nbde-bind": "Updated how a disk unlocks:",
         "at-boot": "Set At boot:", "unlock-pause": "Paused or resumed automatic unlock",
         "unlock-group": "Automatic unlock for a VPN group", "unlock-group-stop": "Stopped automatic unlock of a VPN group",
         "self-unlock-on": "Turned self-unlock on:", "self-unlock-off": "Turned self-unlock off:", "self-unlock over": "Self-unlock ended:",
         "erase": "Erased a person everywhere", "handover": "Handed over what a person owns on", "netboot": "Started a reinstall over the network",
         "netboot-cancel": "Cancelled a reinstall over the network", "export": "Exported a person's data",
         "ai-load": "Loaded a model on", "card": "Wrote the SD card of", "ssh login": "Logged in by SSH", "ssh sudo": "Ran with sudo",
         "ssh logins left out": "SSH logins left out"}
# what failed, as one word for the thing (kiwi2, 13 Dec 2026: a failed update read "Updated", and the owner read it as
# nothing happened); others keep their word and the mark that says it did not work
FAILED = {"admin-login": "Admin login unchanged", "peer-remove": "VPN peer removal failed", "update": "Update failed", "self-update": "Control node update failed", "apply": "Apply failed", "backup": "Backup of the network failed", "save": "Backup failed",
          "restore": "Restore failed", "setup": "Setup failed", "move": "Move failed", "move-gone": "Move failed",
          "switch": "Switchover failed", "switch-gone": "Start on the standby failed", "old-data": "Old data not removed", "remove-left": "Old app folder removal failed", "rotate": "SSH key rotation failed", "rotate-seed": "Secret rotation failed",
          "rotate-ring": "Tang key rotation failed", "rotate-luks": "New LUKS password failed", "rotate-machine-key": "WireGuard key rotation not finished", "unlock": "Unlock failed", "address-allow": "Address not allowed", "boot-key-accept": "Boot key not accepted", "router": "Router setup failed",
          "rotate-ca": "CA rotation failed", "rotate-wireguard": "WireGuard key rotation failed",
          "vps-revert": "Server snapshot not put back", "vps-rescue": "Rescue system not switched", "reboot": "Reboot failed",
          "self-unlock-on": "Self-unlock not on", "self-unlock-off": "Self-unlock still on",
          "handover": "Hand-over failed", "remove-erase": "Erase not finished", "build": "Install media failed", "desk-build": "Install media failed", "desk-joined": "One-time VPN key still there", "firmware": "Firmware update failed",
          "firmware-now": "Firmware update failed", "netboot": "Reinstall failed", "card": "SD card not written",
          "adopt": "Adoption failed", "adopt-debian": "Adoption failed", "remove": "Not removed", "wake": "Power on failed", "poweroff": "Power off failed",
          "nbde-tang": "Network unlock not set up", "nbde-bind": "Disk unlock not updated", "at-boot": "At boot not set",
          "unlock-away": "Unlock away not set", "unlock-pause": "Automatic unlock not changed",
          "ring-on": "Tang server not turned on", "ring-off": "Tang server not turned off",
          "ring-public": "Tang server not made public", "ring-private": "Public access not ended",
          "tell-test": "Test notification not sent", "mtu": "MTU not measured", "mtu-write": "MTU not written",
          "start-new": "Backup failed", "start-anyway": "Start failed", "backup-to": "Backup server not set", "prune": "Old backups not removed",
          "vps-restart": "Server restart failed", "vps-snapshot": "Server snapshot failed", "ai-load": "Model not loaded",
          "erase": "Erase not finished", "export": "Export failed", "boot-keys": "Boot SSH keys not written", "service": "Container action failed",
          "status": "Check failed", "watch": "Check failed", "check": "Name check failed", "plan": "Preview failed", "doctor": "Tool check failed"}
# while it runs or waits (the control page's words since 2.200)
DOING = {"admin-login": "Changing admin login", "peer-remove": "Removing a VPN peer from", "status": "Checking", "plan": "Previewing", "apply": "Applying to", "check": "Checking the names", "adopt": "Adopting", "adopt-debian": "Adopting",
        "backup": "Backing up the network", "watch": "Checking for rebooted masters", "save": "Backing up",
        "update": "Updating the network", "self-update": "Updating the control node first",
        "vps-restart": "Restarting at its hosting provider:", "vps-snapshot": "Taking a server snapshot of",
        "boot-keys": "Writing the boot systems' SSH keys", "address-allow": "Allowing a new address for the unlock of", "boot-key-accept": "Accepting a new boot key of", "router": "Setting up the router",
         "rotate-ca": "CA rotation", "rotate-wireguard": "WireGuard key rotation of a master",
         "vps-revert": "Putting back a server snapshot of", "vps-rescue": "Switching the rescue system of", "rotate": "Rotating the SSH keys", "setup": "Setting up", "build": "Making the install media of", "desk-build": "Making the install media of", "desk-joined": "Removing the one-time VPN key of", "restore": "Restoring on", "unlock": "Unlocking", "wake": "Powering on", "remove": "Removing", "remove-erase": "Erasing and removing", "reboot": "Rebooting", "poweroff": "Powering off",
        "firmware": "Installing firmware updates on", "firmware-now": "Installing firmware updates and rebooting",
        "rotate-seed": "Rotating the service secrets", "tell-test": "Sending a test notification",
        "rotate-ring": "Rotating the Tang keys of a Tang server", "rotate-luks": "Giving a new LUKS password to",
        "rotate-machine-key": "Rotating the machines' WireGuard keys",
        "nbde-tang": "Setting up network unlock",
        "self-unlock-on": "Turning self-unlock on:", "self-unlock-off": "Turning self-unlock off:",
        "ring-off": "Turning a Tang server off:", "ring-on": "Turning a Tang server on:",
        "ring-public": "Making a Tang server publicly available:", "ring-private": "Ending the public access to a Tang server:",
        "unlock-away": "Setting the unlock away from home of",
        "nbde-bind": "Updating how a disk unlocks:", "at-boot": "Setting At boot:",
        "unlock-pause": "Pausing or resuming automatic unlock",
        "move": "Moving an app between", "move-gone": "Moving an app from its newest backup, between", "switch": "Switching over to its warm standby, from",
        "switch-gone": "Starting an app on its warm standby, instead of on",
        "old-data": "Removing old data", "remove-left": "Removing old app folders from",
        "start-new": "Backing up without restoring:", "start-anyway": "Starting without all of its data on", "backup-to": "Setting where backups go:", "prune": "Removing old backups on",
        "doctor": "Checking the tools of this machine", "service": "Restarting, stopping or starting a container on",
        "erase": "Erasing a person everywhere", "handover": "Handing over what a person owns on", "export": "Exporting a person's data",
        "netboot": "Preparing a reinstall over the network of",
        "netboot-cancel": "Cancelling a reinstall over the network of", "mtu": "Measuring the MTU of", "mtu-write": "Writing the MTU found for",
        "ai-load": "Loading a model on", "card": "Writing the SD card of"}
KIND_OF = {"peer-remove": "change", "apply": "change", "setup": "change", "restore": "change", "move": "change", "move-gone": "change", "switch": "change", "switch-gone": "change", "remove": "change", "remove-erase": "change",
           "old-data": "change", "remove-left": "change", "handover": "change",
           "adopt": "change", "rotate": "change", "rotate-seed": "change", "rotate-ring": "change", "rotate-luks": "change", "rotate-machine-key": "change", "update": "update",
           "self-update": "update",
           "backup": "backup", "save": "backup", "prune": "backup", "start-new": "backup", "start-anyway": "start", "backup-to": "change", "reboot": "start", "wake": "start",
           "poweroff": "start", "self-unlock-on": "change", "self-unlock-off": "change", "self-unlock over": "change", "unlock": "start", "address-allow": "change", "boot-key-accept": "change", "router": "change", "rotate-ca": "change", "rotate-wireguard": "change", "vps-revert": "change", "vps-rescue": "change", "disk unlocked": "start", "disk password refused": "start", "boot key differs": "start", "erase": "change", "firmware": "update", "firmware-now": "update",
           "netboot": "change", "netboot-cancel": "change", "ai-load": "change", "card": "change",
           "ssh login": "task", "ssh sudo": "task"}     # (somebody at a machine: no change of the network's own)
OPENED = re.compile(r"(list of backups|folder of a backup) opened|files of a backup downloaded|backup not opened|download from a backup ")
# what a machine told of who logged in there (Control.ssh_logins): folded in a list for people (fold), and with what is
# said about them not counted where the newest lines are asked for (Control.audit_tail): they push nothing else out
SSH = ("ssh login", "ssh sudo")
SSH_SAID = SSH + ("ssh logins left out",)
# what a controller does unasked, all the time: in the audit log's file, not in a list for people (Control.audit_tail)
ROUTINE = ("watch token made", "unlock kit fetched")
FILTERS = (("all", "All"), ("changes", "Changes"), ("backups", "Backups"), ("problems", "Problems"))
SAME = 900          # seconds: the control node's record and the machine's own of one thing


def _ts(s):
    """Epoch seconds of an ISO time, with or without its offset (without one, as an old journalctl's list of starts has it: the network's time)."""
    s = str(s or "").strip()
    if not s:
        return 0.0
    s = s.replace("Z", "+00:00")
    m = re.match(r"(.*[T ]\d\d:\d\d(?::\d\d)?)(?:\.\d+)?([+-]\d\d):?(\d\d)$", s)
    if m:
        s = "%s%s:%s" % m.groups()
    try:
        d = datetime.fromisoformat(s.replace(" ", "T", 1))
    except ValueError:
        try:
            return float(s)
        except ValueError:
            return 0.0
    return (d if d.tzinfo else d.replace(tzinfo=util.zone())).timestamp()


def said_at(iso, form="%Y-%m-%d %H:%M"):
    """A stored ISO time as people read it (util.at)."""
    t = _ts(iso)
    return util.at(t, form) if t else str(iso or "")


def _own(e):
    """An entry the machine remembers (kiwi-server history)."""
    what, k = e.get("what") or "", e.get("kind") or ""
    kind = {"apply": "change", "update": "update", "backup": "backup", "runbook": "runbook", "boot": "start"}.get(k)
    state = "ok"
    if k == "failed":
        state = "failed"
        kind = "backup" if "backup" in what else "update" if "update" in what else "change"
    if k == "boot":
        state = ""
    m = re.match(r"applied: (.*?)(?:, from (\S+))?$", what)
    who = ""
    if m:
        what, who = "Applied (%s)" % m.group(1), m.group(2) or ""
    return {"time": e.get("time") or "", "ts": _ts(e.get("time")), "what": what[:1].upper() + what[1:], "who": who,
            "kind": kind or "change", "state": state, "detail": e.get("detail") or "", "job": "", "source": "machine",
            "hosts": []}


def person(who):
    """Who did it, as the audit log shows it: an admin by their account's name, the network password as such (backlog 184)."""
    who = str(who or "")
    return who[8:] if who.startswith("account:") else "network password" if who == "admin" else who


def fold(log):
    """The audit log's lines, the newest first, with the SSH logins folded for a list people read: one line per person,
    address, machine and hour for the logins and one for the sudo runs, where the newest of them is. It carries `count`
    (how many) and `parts` (the programs run with sudo, the newest first). `SSH key` is nobody's name: a line per key.
    The log itself keeps every entry; a line that is folded already stays as it is."""
    out, lines = [], {}
    for e in log or []:
        if e.get("what") not in SSH:
            out.append(e)
            continue
        key = (e["what"], e.get("user"), e.get("person"), e.get("as"), tuple(e.get("hosts") or []), e.get("address"),
               e.get("key") if e.get("user") == "SSH key" else "", int(_ts(e.get("when") or e.get("time")) // 3600))
        first = lines.get(key)
        if first is None:
            first = lines[key] = dict(e, count=0, parts=[])
            out.append(first)
        first["count"] += e.get("count") or 1
        for x in e.get("parts") or ([e["part"]] if e.get("part") else []):
            if x not in first["parts"]:
                first["parts"].append(x)
    return out


def _logged(e):
    """A line of the control node's log: who did what there."""
    a = e.get("what") or ""
    if a == "netboot" and e.get("netboot") == "cancel":
        a = "netboot-cancel"
    who = str(e.get("person") or "") or person(e.get("user"))       # (whose the controller is; which one: `device`)
    if who == "?":              # (a device nobody knows yet: from where it asked)
        who = ""
    if e.get("address"):
        who = "%s (%s)" % (who, e["address"]) if who else "From %s" % e["address"]
    said = None if a in VERBS else auditwords.said(e)
    what, detail = said["title"] if said else VERBS.get(a, a[:1].upper() + a[1:]), str(e.get("error") or "")[:200]
    if a == "unlock" and e.get("pc_unlock"):
        what = "Requested disk unlock"
    info = (said or {}).get("info") or ""
    if auditwords.link_outcome(e):
        detail = said["line"]
    if a in SSH and e.get("user") == "SSH key" and e.get("key"):    # (nobody's name: which key it was)
        detail = "Key %s" % e["key"]
        info = detail + "."
    if a == "boot-key-accept" and e.get("key"):     # (which key, to compare with the one the machine shows)
        detail = detail or "Key %s" % e["key"]
        info = "Key %s." % e["key"]
    if a == "ssh sudo" and len(e.get("parts") or []) > 3:
        detail = "; ".join(x for x in (detail, ", ".join(e["parts"])) if x)
        info = ("%s Programs: %s." % (info, ", ".join(e["parts"]))).strip()
    if a == "ssh sudo" and e.get("parts"):
        what += " · %s%s" % (", ".join(e["parts"][:3]), " +%d" % (len(e["parts"]) - 3) if len(e["parts"]) > 3 else "")
    elif e.get("part"):
        what += " · %s" % e["part"]
    if e.get("allowed_address"):                    # (there only for who may allow one: Control.audit_tail)
        what += " · %s" % e["allowed_address"]
    if a == "ssh login" and (e.get("count") or 1) > 1:
        what += " · %d times" % e["count"]
    if a == "remove-erase" and e.get("kept"):          # (a data disk its erase did not take: never "Erased and removed")
        from . import wipe
        what, detail = "Removed · Disk not erased", wipe.not_erased(e["kept"])[:200]
        info = detail + "."
    if a == "remove-erase" and e.get("left"):          # (its network backup on /boot, its ISO at its provider)
        from . import wipe
        info = " ".join([x for x in (info,) if x] + wipe.besides(e["left"]))
        detail = detail if e.get("kept") else info[:200]
    if a in ("erase", "export", "handover") and e.get("name"):      # whom: the account's name, nothing more of the person
        what += " · %s" % e["name"]
    # told later than it happened (an unlock while the control node itself was down): in its place by when it happened
    at = e.get("when") or e.get("time")
    if a == "disk unlocked" and e.get("how"):       # (as the machine kept it: bootopen.py)
        what += {"tang": " · Tang server", "tpm": " · TPM", "console": " · at the console"}.get(e["how"], "")
        what += " · SSH key not on record" if e.get("stranger") else ""
        what += " · its SSH log was full" if e.get("full") else ""
        if e.get("user") == "control":              # (no controller's own key: who or what it was, or from where)
            who = str(e.get("by") or e.get("address") or "")
    if e.get("way"):
        what += " · %s" % ("over the LAN" if e["way"] == "lan" else "through %s" % e["way"])
    line = (said or {}).get("line") or ""
    if a in ("ring-off", "ring-on", "ring-public", "ring-private") and e.get("tang") and not e.get("hosts"):      # (its title ends with a colon: which one)
        what += " %s" % e["tang"]
    else:
        line = line or _set(a, e)
    return {"time": at or "", "ts": _ts(at), "what": what, "who": who, "part": e.get("part") or "",
            "kind": KIND_OF.get(a, "backup" if OPENED.match(a) else "task"), "state": e.get("result") or "", "detail": detail,
            "job": str(e.get("job") or ""), "source": "control", "action": a, "hosts": _machines(e.get("hosts")),
            "line": line, "info": info, "named": bool(said and said["named"]),
            "device": str(e.get("user") or "") if e.get("person") else ""}


# what was set, as the signed line keeps it (Control.start, the review of 26 Dec 2026): the row's second line. The words of
# the settings' own options (form.py), the rest as the control node's planned restarts and the page's "Unlock it too" say it
SET = {"at-boot": {"automatic": "Automatic", "planned": "Planned restarts", "on-demand": "On demand"},
       "unlock-pause": {"on": "Paused", "off": "Resumed"},
       "unlock-away": dict({"off": "Off", "on-demand": "On demand", "automatic": "Automatic"}, **{str(h): "Automatic for %d h" % h for h in range(1, 25)}),
       "unlock": {"data": "Data disks", "planned": "Before a planned restart", "over": "After a planned restart", "no-emergency": "Without its emergency key"},
       "reboot": {"no-unlock": "Disk not unlocked"}, "wake": {"no-unlock": "Disk not unlocked"}}


def _set(a, e):
    """The second line of a row whose task set a value: At boot's, the pause's, which Tang server; "" for the others."""
    if a in ("ring-off", "ring-on", "ring-public", "ring-private", "rotate-ring") and e.get("tang"):
        return "Tang server %s" % e["tang"]
    word = SET.get(a, {}).get(str(e.get("at") or ""), "")
    if a in ("unlock-group", "unlock-group-stop") and e.get("group"):
        till = e.get("until")
        return "%s · until %s" % (e["group"], util.at(till, "%-d %b %H:%M")) if isinstance(till, int) and till else str(e["group"])
    if a == "at-boot" and word and e.get("group"):
        return "%s for the VPN group %s" % (word, e["group"])
    if a == "at-boot" and word and not e.get("hosts"):
        return "%s for the network" % word
    return word


def _machines(hosts):
    """The machines of a task, without its options ("--careful", "--reboot" were listed as machines, 13 Dec 2026)."""
    return [str(h) for h in hosts or [] if not str(h).startswith("-")]


def _one_per_job(log):
    """The control node logs a task twice, when it starts and with its result: one entry, at its start, with the
    result's state and error (13 Dec 2026: one failed update was two entries that both read "Updated")."""
    out, seen = [], {}
    for e in log or []:
        item = _logged(e)
        if item["state"] == "restarted" and not e.get("left"):      # its own restart at its last step: done
            item["state"] = "ok"
        first = seen.get(item["job"]) if item["job"] else None
        if first is None:
            if item["job"]:
                seen[item["job"]] = item
            out.append(item)
            continue
        # The newest line comes first. Only the start usually says which app or model the job was about.
        if item["part"] and not first["part"] and item["action"] == first["action"]:
            first["part"] = item["part"]
            first["what"] += " · %s" % item["part"]
        # A network update can end with one result per machine. A finished one cannot speak for the others.
        if item["action"] == "update":
            first["hosts"] += [h for h in item["hosts"] if h not in first["hosts"]]
            if first["state"] == "failed" or first["state"] == "stopped" and item["state"] != "failed":
                continue
        if item["state"]:
            first["state"] = item["state"]
        if item["detail"]:
            first["detail"] = item["detail"]
    return out


def _job(j):
    a = j.get("action") or ""
    if a == "netboot" and j.get("module") == "cancel":
        a = "netboot-cancel"
    when = j.get("started") or j.get("id") or ""
    doing = (j.get("state") or "") in ("running", "waiting")
    what = "Requested disk unlock" if a == "unlock" and j.get("pc_unlock") else (DOING if doing else VERBS).get(a, a)
    return {"time": when, "ts": _ts(when), "what": what, "who": str(j.get("person") or "") or person(j.get("user")),
            "device": str(j.get("user") or "") if j.get("person") else "",
            "kind": KIND_OF.get(a, "task"), "state": j.get("state") or "", "detail": "", "job": j.get("id") or "",
            "source": "control", "action": a, "hosts": _machines(j.get("hosts"))}


def merge(own=None, jobs=(), log=()):
    """One list, newest first: a task and its log line are one entry, and so are the control node's
    apply and the machine's own record of it (who from the one, what exactly from the other)."""
    items = _one_per_job(fold(log))
    for j in (_job(x) for x in jobs or []):
        twin = next((i for i in items if i.get("job") == j["job"] and j["job"]), None) or \
            next((i for i in items if i.get("action") == j["action"] and not i["job"] and i["hosts"] == j["hosts"]
                  and abs(i["ts"] - j["ts"]) <= SAME), None)
        if twin:
            twin["job"] = j["job"]
            if not twin["state"] or twin["state"] in ("waiting", "running"):
                twin["state"] = j["state"]
        else:
            items.append(j)
    for o in (_own(e) for e in own or []):
        twin = next((i for i in items if i["source"] == "control" and i["kind"] == o["kind"] == "change"
                     and abs(i["ts"] - o["ts"]) <= SAME and not i.get("merged")), None)
        if twin:
            twin["merged"] = True
            twin["detail"] = o["what"]
            if o["state"] == "failed":
                twin["state"] = "failed"
        else:
            items.append(o)
    items.sort(key=lambda i: i["ts"], reverse=True)
    for i in items:
        i.pop("merged", None)
        if i["state"] in ("running", "waiting") and i.get("action"):       # still going: said as going
            i["what"] = DOING.get(i["action"], i["what"]) + (" · %s" % i["part"] if i.get("part") else "")
        elif i["state"] in ("stopped", "restarted") and i.get("action") in ("update", "self-update"):
            i["what"] = "Update unfinished"
        elif i["state"] == "failed" and i.get("action") in FAILED:          # failed: said as failed
            i["what"] = FAILED[i["action"]] + (" · %s" % i["part"] if i.get("part") else "")
    return items


def keep(items, which):
    """The entries a filter shows: all, changes, backups or problems."""
    if which == "changes":
        return [i for i in items if i["kind"] in ("change", "update", "runbook")]
    if which == "backups":
        return [i for i in items if i["kind"] == "backup"]
    if which == "problems":
        return [i for i in items if i["state"] == "failed"]
    return list(items)


def by_day(items, now=None):
    """[(day's name, [entries])]: Today, Yesterday, then the weekday and the date."""
    now = util.local(now if now is not None else time.time())
    out = []
    for i in items:
        d = util.local(i["ts"]).date() if i["ts"] else None
        name = ("Today" if d == now.date() else "Yesterday" if d == (now - timedelta(days=1)).date()
                else d.strftime("%A, %d %B") if d else "Earlier")
        if not out or out[-1][0] != name:
            out.append((name, []))
        out[-1][1].append(i)
    return out


def clock(i):
    """The time of day of an entry, HH:MM."""
    return util.at(i["ts"]) if i["ts"] else ""


STATE_WORDS = {"failed": "did not work", "running": "running", "waiting": "waiting",
               "restarted": "cut by a restart", "stopped": "stopped"}     # (of the control node, before the job's end: see its `left`)


def badge(i):
    """The word for how an entry ended, only when it is worth a look (done says nothing)."""
    return STATE_WORDS.get(i["state"], "")
