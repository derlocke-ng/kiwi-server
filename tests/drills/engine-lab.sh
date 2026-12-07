#!/usr/bin/env bash
# The engine's lab (docs/design/engine.md, step 2): a made-up network of virtual machines on a VM host
# (tests/drills/lab-vm.sh makes them), run from this checkout, with its control node on the code under
# test. Nothing of it is on the home LAN, in this computer's keyring or in its settings: the network's
# folder is in RAM (KIWI_LAB_DIR), a `secret-tool` that always fails stands first in PATH, and kiwi-server's
# own settings go to a folder of the lab's.
#
#   engine-lab.sh kiwi ARGS...        kiwi-server from this checkout, as the lab runs it (through the jump host)
#   engine-lab.sh on ADDRESS COMMAND  a command on a lab machine, with the network's own admin login
#   engine-lab.sh image               the control image built from this checkout on the VM host, loaded onto ctl
#   engine-lab.sh login               the control node opens the network (its password, a test value, on stdin there)
#   engine-lab.sh state               what each machine runs: its pieces, what failed, its agent's last words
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
state)
    for a in $MACHINES; do
        echo "== $a"
        on "$a" 'sudo sh -c "hostname; printf \"runs: \"; awk \"{print substr(\\\$1,1,10), substr(\\\$2,1,10)}\" /var/lib/kiwi-server/engine/current 2>/dev/null || echo nothing yet; \
            [ -s /var/lib/kiwi-server/engine/failed ] && { printf \"failed: \"; cut -d\" \" -f3- /var/lib/kiwi-server/engine/failed | cut -c1-220; }; \
            journalctl -t kiwi-agent --no-pager -n 2 -o cat | cut -c1-200"' 2>&1 | tail -n 6
    done ;;
*)
    echo "kiwi ARGS | on ADDRESS COMMAND | image | login | state" >&2; exit 2 ;;
esac
