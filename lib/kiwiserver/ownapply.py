"""How the control node's own machine ends an apply that restarts the page (backlog 731).

The unit kiwi-self-apply goes on while the page restarts under it, and the job that asked for it was cut there: it read
"restarted", with its own machine "running", though everything went through (30 Dec 2026). So the unit leaves its word in the
control node's folder, as kiwi-own-guard does: at its start which job it is for and which start of the machine that was, at its end
how it ended. The page reads it when it is back (Control._own_applied), also while the secret store is closed, when a report of the
machine's agent is refused. While the unit runs it touches the file. One that ended without a word (a power cut, killed) is known by
another start of the machine, or by a file that nobody touches any more.
"""
import json
import os
import re
import shlex
import time

from . import jobsummary, util

NOTE = "own-apply"          # in the control node's folder (control/)
STEPS = "own-apply.json"    # beside it: what the network notes of this machine when that went well (keep)
JOB = "KIWI_JOB_ID"         # in the environment of a job's command: the job
BEAT, SILENT = 30, 300      # seconds between two touches; without one for this long the unit runs no more
MOST = 4 * 3600             # seconds it is said to run
BOOT = "/proc/sys/kernel/random/boot_id"        # (one kernel: the page's container reads the machine's)
FAILED = "/var/lib/kiwi-server/role.failed"

# before the role, with unitsh.PRELUDE. own_says: what comes on stdin after the job's name, whole or not at all, also when the
# power goes. Its folder is asked of the container that runs now (as own_note does): the role may start another one
BEGINS = r"""
own_file= own_began=$(date +%s) own_images= own_lost=
own_says() {
    [ -n "$own_file" ] || return 0
    { printf 'job %s\nboot %s\n' KIWI_JOB "$(cat KIWI_BOOT)"; cat; } | kiwi_put "$own_file" 0600 || true
}
own_beat=$(podman ps -a --format '{{.Names}}' 2>/dev/null | grep -- '-control$' | head -n 1)
[ -z "$own_beat" ] || own_file=$(podman inspect -f '{{range .Mounts}}{{if eq .Destination "/fleet"}}{{.Source}}{{end}}{{end}}' "$own_beat" 2>/dev/null)
own_beat=
if [ -n "$own_file" ] && [ -d "$own_file/control" ]; then
    own_file=$own_file/control/KIWI_NOTE own_images=$(mktemp)
    own_says < /dev/null
    # (four hours at most: a step that hangs is then no longer said to run, and the job can be asked for again)
    ( for i in $(seq KIWI_BEATS); do sleep KIWI_BEAT; touch -c "$own_file"; done ) > /dev/null 2>&1 < /dev/null &
    own_beat=$!
else own_file=; fi
"""
# around the update of the images: what it says of each goes into $own_images too. Without that file nobody knows how it went ($own_lost)
TEE = """{ %s
} | tee "${own_images:-/dev/null}"
own_ends=("${PIPESTATUS[@]}")
images=${own_ends[0]}
[ -n "$own_images" ] && [ "${own_ends[1]}" = 0 ] || own_lost=1"""
# at its end, in $end how the unit ends
ENDS = r"""
if [ -n "$own_file" ]; then
    kill "$own_beat" 2>/dev/null
    { printf 'role %s\nexit %s\n' "$role" "$end"
      [ -z "KIWI_UPDATE" ] || echo "update ${own_lost:+lost}"
      if [ "$role" != 0 ] && [ "$(stat -c %Y KIWI_FAILED 2>/dev/null || echo 0)" -ge "$own_began" ]; then sed -n 's/^step: /step /p' KIWI_FAILED | head -n 1; fi
      [ -z "$own_images" ] || grep '^images: ' "$own_images"; } | own_says
    [ -z "$own_images" ] || rm -f "$own_images"
fi
"""


def job():
    """The control node's job this command runs in, or ""."""
    jid = os.environ.get(JOB) or ""
    return jid if re.fullmatch(r"[0-9a-z-]{1,64}", jid) else ""


def keep(folder, jid, steps):
    """What the job's command notes once the role is in (fleetstate steps). The restart can end that command first: the page takes
    them then (took)."""
    util.write_text(os.path.join(folder, STEPS), json.dumps({"job": jid, "steps": steps}), 0o600)


def took(folder, jid, remove=True):
    """The steps kept for this job. Leave them in place while the page writes them into the network's state."""
    path = os.path.join(folder, STEPS)
    try:
        got = json.loads(util.read_text(path))
        if got["job"] != jid:
            return []
        steps = list(got["steps"])
    except (FileNotFoundError, ValueError, KeyError, TypeError):
        return []
    if remove:
        os.remove(path)
    return steps


def begins(jid):
    return BEGINS.replace("KIWI_JOB", shlex.quote(jid)).replace("KIWI_BOOT", BOOT).replace("KIWI_NOTE", NOTE).replace("KIWI_BEATS", str(MOST // BEAT)).replace("KIWI_BEAT", str(BEAT))


def ends(update):
    """`update`: does this unit fetch newer images too?"""
    return ENDS.replace("KIWI_FAILED", FAILED).replace("KIWI_UPDATE", "1" if update else "")


def read(folder):
    """What the unit left in the control node's folder: {job, boot, role and exit (numbers), step, touched}, of one that fetched newer
    images too `update` ("lost": what it said of them is not known) and images: [its lines]; {} without it."""
    path = os.path.join(folder, NOTE)
    try:
        lines, got = util.read_text(path).splitlines(), {"images": [], "touched": os.stat(path).st_mtime}
    except (OSError, ValueError):
        return {}
    for line in lines:
        word, _, rest = line.partition(" ")
        if word == "images:":
            got["images"].append(line)
        elif word in ("job", "boot", "step", "update"):
            got[word] = rest[:200]
        elif word in ("role", "exit") and rest.isdigit():
            got[word] = int(rest)
    return got


def runs(note, now=None):
    """Does the unit that left this word still run?"""
    try:
        boot = util.read_text(BOOT).strip()
    except OSError:
        return False
    return "exit" not in note and note.get("boot") == boot and (time.time() if now is None else now) - note.get("touched", 0) < SILENT


def said(name, note):
    """(the lines the job's command would have said at the end of its own machine `name`, the job's exit status for them). Whether the
    unit fetched newer images is the unit's word: an apply brings an update that was missed (cli.cmd_apply, catch_up)."""
    rc, update = note["exit"], "update" in note
    if not update:
        lines = [":: %s: applied" % name] if rc == 0 else []
    else:
        missing = jobsummary.image_waits("\n".join(note["images"]))
        lines = [":: %s: image waits: %s" % (name, x) for x in missing]
        if rc == 75:
            lines.append(":: %s: update waits: %s" % (name, jobsummary.AGAIN))
        elif rc == 0 and note["update"] == "lost":
            lines.append(":: %s: update waits: How the update of its container images ended is not known." % name)
            rc = 75
        elif rc == 0 and missing:
            lines.append(":: %s: update held: %s" % (name, missing[0]))
            rc = 75
        elif rc == 0:
            lines += [":: %s: applied" % name, ":: %s: update complete" % name]
    if rc not in (0, 75) or rc == 75 and not update:
        why = "Its container images were not updated. Update on its page tries again." if note.get("role") == 0 else \
            'The role stopped at "%s". Its log on the page of %s says more.' % (note["step"], name) if note.get("step") else \
            "The role failed. Its log on the page of %s says why." % name
        lines += ["error: %s: %s" % (name, why), "error: failed: %s" % name]
        rc = 1
    return lines, rc
