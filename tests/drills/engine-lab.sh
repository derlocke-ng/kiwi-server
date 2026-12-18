#!/usr/bin/env bash
# The engine's lab (docs/design/engine.md, step 2): a made-up network of virtual machines on a VM host
# (tests/drills/lab-vm.sh makes them), run from this checkout, with its control node on the code under
# test. Nothing of it is on the local network, in this computer's keyring or in its settings: the network's
# folder is in RAM (KIWI_LAB_DIR), a `secret-tool` that always fails stands first in PATH, and kiwi-server's
# own settings go to a folder of the lab's.
#
#   engine-lab.sh kiwi ARGS...        kiwi-server from this checkout, as the lab runs it (through the jump host)
#   engine-lab.sh on ADDRESS COMMAND  a command on a lab machine, with the network's own admin login
#   engine-lab.sh image               the control image built from this checkout on the VM host, loaded onto ctl
#   engine-lab.sh login               the control node opens the network (its password, a test value, on stdin there)
#   engine-lab.sh state               what each machine runs: its pieces, what failed, its agent's last words
#   engine-lab.sh desk-media NAME DEST  a desktop's install media made on its page (Make them, Fetch), to DEST on the VM host
#   engine-lab.sh check2 [ADDRESS]    step 2's second check: the control node stopped, a machine (deb2) restarted: its
#                                     parts and its mesh come back by themselves (passed 8 Dec 2026 in 144 s; counted
#                                     only on its new boot)
#
# The network (made by hand on 7 Dec 2026, see notes at the end): gate 192.168.122.250 (master), ctl
# 10.79.0.20 (control node), deb2 10.79.0.21 (a node with a web part); all Debian 13 cloud images taken
# over as they run, their plain disks accepted (quiet: [disk-plain]).
set -u
L=${KIWI_LAB_DIR:-/run/user/1000/kiwi-lab}
VMHOST=${VMHOST:-sh3}
D=/mnt/nvme_2tb/share/virt/kiwi-lab
CTL=${LAB_CTL:-10.79.0.20}
MACHINES=${LAB_MACHINES:-"192.168.122.250 10.79.0.20 10.79.0.21"}
top=$(cd "$(dirname "$0")/../.." && pwd)
lab() { env -u DISPLAY -u WAYLAND_DISPLAY XDG_CONFIG_HOME="$L/config" PATH="$L/bin:$PATH" KIWI_SSH_JUMP="$VMHOST" "$@"; }
on() { ssh -o BatchMode=yes -o ConnectTimeout=15 -o ProxyJump="$VMHOST" -o IdentitiesOnly=yes -i "$L/secrets/admin_ed25519" \
           -o UserKnownHostsFile="$L/secrets/known_hosts" -o StrictHostKeyChecking=yes "core@$1" "$2"; }
[ -f "$L/fleet.yaml" ] || { echo "no lab network in $L" >&2; exit 1; }

case ${1:-} in
kiwi)
    shift; lab "$top/bin/kiwi-server" "$@" ;;
on)
    on "${2:?its address}" "${3:?a command}" ;;
image)
    (cd "$top" && tar --exclude=__pycache__ -czf - bin lib roles modules data kiwi.manifest container) \
        | ssh -o BatchMode=yes "$VMHOST" "rm -rf $D/engine-build && mkdir -p $D/engine-build && tar -xzf - -C $D/engine-build \
            && cd $D/engine-build && docker build -q -f container/Containerfile.control -t localhost/kiwi-control:engine . | tail -n 1" || exit 1
    ssh -o BatchMode=yes "$VMHOST" 'docker save localhost/kiwi-control:engine | gzip -1' | on "$CTL" 'gunzip | sudo podman load' | tail -n 1 ;;
login)
    # from inside its own container: the password never on a command line
    cat > "$L/login.py" <<'PY'
import sys, urllib.request, urllib.parse, urllib.error
pw = sys.stdin.readline().rstrip("\n")
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None
req = urllib.request.Request("http://127.0.0.1:8740/login", data=urllib.parse.urlencode({"password": pw}).encode(), headers={"Origin": "null"})
try:
    print("status", urllib.request.build_opener(Stay).open(req, timeout=120).status)
except urllib.error.HTTPError as e:
    print("logged in" if e.code == 303 and e.headers.get("set-cookie") else "NOT logged in: %s" % e.code)
PY
    on "$CTL" 'cat > /tmp/login.py && sudo podman cp /tmp/login.py kn-control:/tmp/login.py; rm -f /tmp/login.py' < "$L/login.py"
    rm -f "$L/login.py"
    printf '%s\n' "${LAB_CONTROL_PASSWORD:-kiwilab-control1}" | on "$CTL" 'sudo podman exec -i kn-control python3 /tmp/login.py' ;;
desk-media)
    # a desktop's install media as a person makes them on its page: log in, Install media, Make them, wait for the
    # task, Fetch the install media. The file goes from the control node straight to the VM host (DEST there)
    name=${2:?the desktop}; dest=${3:?where on the VM host}
    cat > "$L/desk-media.py" <<'PY'
import re, sys, time, urllib.request, urllib.parse, urllib.error
pw, name = sys.stdin.readline().rstrip("\n"), sys.argv[1]
B = "http://127.0.0.1:8740"
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None
op = urllib.request.build_opener(Stay)
def ask(path, form=None, cookie=""):
    req = urllib.request.Request(B + path, data=urllib.parse.urlencode(form).encode() if form is not None else None,
                                 headers={"Origin": "null", "Cookie": cookie})
    try:
        r = op.open(req, timeout=600); return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
st, h, _ = ask("/login", {"password": pw})
cookie = (h.get("set-cookie") or "").split(";")[0]
assert st == 303 and cookie, "not logged in: %s" % st
csrf = re.search(rb'name="csrf" value="([^"]+)"', ask("/desktops/" + name, cookie=cookie)[2]).group(1).decode()
st, h, body = ask("/desktops/%s/media" % name, {"csrf": csrf}, cookie)
job = h.get("location") or ""
assert st == 303 and job.startswith("/jobs/"), "Make them: %s %s" % (st, body[:300])
print("task", job, file=sys.stderr)
import glob, json
jid = job.rsplit("/", 1)[1]
for _ in range(360):            # the task as the control node keeps it (its page says the same)
    meta = json.load(open(glob.glob("/run/kiwi/*/jobs/%s.json" % jid)[0]))
    if meta.get("state") in ("ok", "failed"):
        break
    time.sleep(10)
log = open(glob.glob("/run/kiwi/*/jobs/%s.log" % jid)[0], errors="replace").read()
print(meta.get("state"), log[-1200:], file=sys.stderr)
if meta.get("state") != "ok":
    sys.exit(1)
st, h, data = ask("/desktops/%s/media" % name, cookie=cookie)
assert st == 200 and len(data) > 100 * 2**20, "Fetch the install media: %s, %d bytes" % (st, len(data))
sys.stdout.buffer.write(data)
PY
    on "$CTL" 'cat > /tmp/desk-media.py && sudo podman cp /tmp/desk-media.py kn-control:/tmp/desk-media.py; rm -f /tmp/desk-media.py' < "$L/desk-media.py"
    rm -f "$L/desk-media.py"
    printf '%s\n' "${LAB_CONTROL_PASSWORD:-kiwilab-control1}" | on "$CTL" "sudo podman exec -i kn-control python3 /tmp/desk-media.py $name" \
        | ssh -o BatchMode=yes "$VMHOST" "cat > '$dest.part' && mv '$dest.part' '$dest' && ls -la '$dest'" ;;
walk)
    # a check of the page as a person clicks it (a Python file with steps; `ask` and `cookie` given), run inside the
    # control node's container: the page at 127.0.0.1, the password by stdin, nothing of it on a command line
    file=${2:?a Python file with the steps}; shift 2
    { cat <<'PY'
import json, re, sys, time, urllib.request, urllib.parse, urllib.error
pw = sys.stdin.readline().rstrip("\n")
B = "http://127.0.0.1:8740"
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None
op = urllib.request.build_opener(Stay)
def ask(path, form=None, cookie="", timeout=600):
    req = urllib.request.Request(B + path, data=urllib.parse.urlencode(form).encode() if form is not None else None,
                                 headers={"Origin": "null", "Cookie": cookie})
    try:
        r = op.open(req, timeout=timeout); return r.status, r.headers, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode(errors="replace")
st, h, _ = ask("/login", {"password": pw})
cookie = (h.get("set-cookie") or "").split(";")[0]
assert st == 303 and cookie, "not logged in: %s" % st
def csrf(path="/"):
    return re.search(r'name="csrf" value="([^"]+)"', ask(path, cookie=cookie)[2]).group(1)
def job(location):
    """A task's end: its state and the end of its log."""
    import glob
    jid = location.rsplit("/", 1)[1]
    for _ in range(360):
        meta = json.load(open(glob.glob("/run/kiwi/*/jobs/%s.json" % jid)[0]))
        if meta.get("state") in ("ok", "failed"):
            break
        time.sleep(5)
    return meta.get("state"), open(glob.glob("/run/kiwi/*/jobs/%s.log" % jid)[0], errors="replace").read()[-1500:]
PY
      cat "$file"; } > "$L/walk.py"
    on "$CTL" 'cat > /tmp/walk.py && sudo podman cp /tmp/walk.py kn-control:/tmp/walk.py; rm -f /tmp/walk.py' < "$L/walk.py"
    rm -f "$L/walk.py"
    # no arguments: none (printf %q of nothing is '', one empty argument: words.py then read only Home)
    args=""; [ $# -gt 0 ] && args=$(printf "%q " "$@")
    printf '%s\n' "${LAB_CONTROL_PASSWORD:-kiwilab-control1}" | on "$CTL" "sudo podman exec -i kn-control python3 /tmp/walk.py $args" ;;
check2)
    m=${2:-10.79.0.21}
    say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
    parts() { on "$m" 'sudo podman ps --format "{{.Names}}" | grep "^kn-" | sort | tr "\n" " "' 2>/dev/null; }
    say "control node: $(on "$CTL" 'sudo systemctl stop kn-control; systemctl is-active kn-control')"
    # its boot's id: the parts are counted only once it really started again (8 Dec 2026: the reboot took longer
    # than the first wait, the parts were counted on the old boot and the check passed before the machine went down)
    boot() { on "$m" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null; }
    b0=$(boot); before=$(parts); say "$m before: $before"
    on "$m" 'sudo systemctl reboot' >/dev/null 2>&1 || true
    t0=$SECONDS; now=""; b=$b0
    while [ $((SECONDS - t0)) -lt 420 ]; do
        b=$(boot)
        if [ -n "$b" ] && [ "$b" != "$b0" ]; then now=$(parts); [ -n "$before" ] && [ "$now" = "$before" ] && break; fi
        sleep 10
    done
    say "$m after its restart ($((SECONDS - t0)) s, $([ -n "$b" ] && [ "$b" != "$b0" ] && echo "started again" || echo "NOT started again")): $now"
    [ -n "$b" ] && [ "$b" != "$b0" ] && [ "$now" = "$before" ] && say "pass: every part is back" || say "FAIL: not every part is back"
    say "control node: $(on "$CTL" 'sudo systemctl start kn-control; sleep 15; systemctl is-active kn-control')" ;;
state)
    for a in $MACHINES; do
        echo "== $a"
        on "$a" 'sudo sh -c "hostname; printf \"runs: \"; awk \"{print substr(\\\$1,1,10), substr(\\\$2,1,10)}\" /var/lib/kiwi-server/engine/current 2>/dev/null || echo nothing yet; \
            [ -s /var/lib/kiwi-server/engine/failed ] && { printf \"failed: \"; cut -d\" \" -f3- /var/lib/kiwi-server/engine/failed | cut -c1-220; }; \
            journalctl -t kiwi-agent --no-pager -n 2 -o cat | cut -c1-200"' 2>&1 | tail -n 6
    done ;;
*)
    echo "kiwi ARGS | on ADDRESS COMMAND | image | login | walk FILE | state" >&2; exit 2 ;;
esac
