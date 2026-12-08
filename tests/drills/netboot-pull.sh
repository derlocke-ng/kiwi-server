#!/usr/bin/env bash
# Netboot with a control node (docs/design/local-first.md, 2; engine.md: machines pull): the control node makes a
# machine's installer and keeps it in RAM; the netboot node's machine agent learns of it with the answer to its
# report, fetches it (signed for it, sealed with its key) and hands it to the netboot app. Runs beside
# netboot-vm.sh's lab (its node, its VMs, its network in KPXE_DIR/net with a secret store and recovery.key).
#
#   netboot-pull.sh up                 the control node on this computer (kiwi-server serve from this checkout in the
#                                      control image, on a copy of the lab network, 127.0.0.1 only), the netboot
#                                      node's machine agent from this checkout
#                                      reporting to it through an SSH tunnel; the lab network's folder joined to it
#   netboot-pull.sh login              the control node opens the network with its (test) password
#   netboot-pull.sh mark NAME [ARGS]   kiwi-server netboot NET NAME --yes ARGS from the lab network's folder, as a
#                                      controller: a job on the control node (e.g. --restart, or --cancel without --yes)
#   netboot-pull.sh state              what the control node keeps, what the netboot app holds, its agent's words
#   netboot-pull.sh down               the control node stopped, the tunnel closed, the agent off the node
#
# Lab traps: the control node's copy (KPXE_DIR/ctl) opens with the lab's recovery key; its own control password is a
# test value (kpxe-control-1). Nothing of it on a disk: KPXE_DIR is in RAM. The node's disk is plain, so the control
# node gives it no secrets bundle of its own (atrest.py): its agent applies nothing, it only fetches installers.
set -u
L=${KPXE_DIR:-/run/user/1000/kpxe}
VMHOST=${VMHOST:-sh3}
PORT=${KPXE_CONTROL_PORT:-18741}
NODE=10.81.0.10
top=$(cd "$(dirname "$0")/../.." && pwd)
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
lab() { env -u DISPLAY -u WAYLAND_DISPLAY XDG_CONFIG_HOME="$L/config" PATH="$L/bin:$PATH" KIWI_SSH_JUMP="$VMHOST" PYTHONPATH="$top/lib" "$@"; }
to() { ssh -o BatchMode=yes -o ConnectTimeout=15 -o ProxyJump="$VMHOST" -o IdentitiesOnly=yes -i "$L/lab_ed25519" \
           -o UserKnownHostsFile="$L/known_hosts" -o StrictHostKeyChecking=accept-new "root@$NODE" "$@"; }
[ -f "$L/net/fleet.yaml" ] && [ -f "$L/recovery.key" ] || { echo "no lab network with a secret store in $L/net (recovery.key)" >&2; exit 1; }

case ${1:-} in
up)
    # the control password set on the lab network's folder (the controller), then its copy for the control node
    lab "$top/bin/kiwi-server" secrets open "$L/net/fleet.yaml" --identity "$L/recovery.key" --for 0 >/dev/null || { say "FAIL opening the store"; exit 1; }
    printf '%s\n' "${KPXE_CONTROL_PASSWORD:-kpxe-control-1}" | lab "$top/bin/kiwi-server" serve "$L/net/fleet.yaml" --set-password >/dev/null \
        || { say "FAIL its control password"; exit 1; }
    rm -rf "$L/ctl"; mkdir -p "$L/ctl/control"
    cp "$L/net/fleet.yaml" "$L/net/secrets.age" "$L/net/secrets.recipients" "$L/ctl/"
    cp "$L/net/control/salt" "$L/ctl/control/"
    # in the control image (fastapi, uvicorn, coreos-installer, butane), this checkout's code, the host's network
    # (127.0.0.1 only); its jobs reach the lab's machines through the VM host as kiwi-server does here (ssh, read-only)
    podman rm -f kpxe-control >/dev/null 2>&1
    podman run -d --name kpxe-control --network host --userns keep-id --security-opt label=disable \
        -v "$top:$top:ro" -v "$L:$L" -v /run/user/1000:/run/user/1000 -v "$HOME/.ssh:$HOME/.ssh:ro" -v "$HOME/.ssh:/fleet/.ssh:ro" \
        -v "$(dirname "$SSH_AUTH_SOCK"):$(dirname "$SSH_AUTH_SOCK")" -e SSH_AUTH_SOCK -e HOME \
        -e XDG_RUNTIME_DIR=/run/user/1000 -e XDG_CONFIG_HOME="$L/config" -e KIWI_SSH_JUMP="$VMHOST" -e PYTHONPATH="$top/lib" -e KIWI_SERVER_HOME="$top" -e KIWI_SERVER_CACHE="$HOME/.cache/kiwi-server" -v "$HOME/.cache/kiwi-server:$HOME/.cache/kiwi-server" \
        -e PATH="$L/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" -e KIWI_CONTROL_HOST=none \
        --entrypoint python3 "${CONTROL_IMAGE:-ghcr.io/derlocke-ng/kiwi-server-control:2}" -m kiwiserver serve "$L/ctl/fleet.yaml" \
        --listen "127.0.0.1:$PORT" --status-minutes 600 >/dev/null || { say "FAIL the control node"; exit 1; }
    n=30; until curl -fsS -o /dev/null "http://127.0.0.1:$PORT/login" 2>/dev/null; do
        n=$((n - 1)); [ $n -gt 0 ] || { podman logs --tail 5 kpxe-control; say "FAIL the control node did not start"; exit 1; }; sleep 2
    done
    say "PASS the control node answers at http://127.0.0.1:$PORT (container kpxe-control)"
    "$0" login || exit 1
    printf '{"url": "http://127.0.0.1:%s", "name": "recovery", "store": "kpxe-lab"}\n' "$PORT" > "$L/net/control/remote"
    lab "$top/bin/kiwi-server" control push "$L/net/fleet.yaml" --force --identity "$L/recovery.key" >/dev/null \
        || { say "FAIL the first push"; exit 1; }
    # the lab network's folder as a controller of it (the recovery key is one of the store's controllers)
    mkdir -p "$L/net/control"
    printf '{"url": "http://127.0.0.1:%s", "name": "recovery", "store": "kpxe-lab"}\n' "$PORT" > "$L/net/control/remote"
    # the netboot node's machine agent, as an apply puts it there, reporting to this control node through a tunnel
    lab python3 - "$L/ctl/fleet.yaml" "http://127.0.0.1:$PORT" > "$L/agent-install.sh" 3> "$L/agent.key" <<'PY'
import os, sys
from kiwiserver import config, clientagent, facts, machineagent as a, util
fleet = config.Fleet.load(sys.argv[1])
host = fleet.hosts["node"]
ca = util.read_text(fleet.resolve_path("secrets/ca/kiwiCA.pem"))
sys.stdout.write(a.INSTALL % {"dir": a.DIR, "url": sys.argv[2], "name": host.name, "ca": ca if ca.endswith("\n") else ca + "\n",
                              "salt": clientagent.salt(fleet), "facts": facts.SCRIPT, "path": a.SCRIPT_PATH, "script": a.SCRIPT,
                              "unit": a.UNIT, "service": a.SERVICE, "timer": a.TIMER, "last": a.LAST_SERVICE})
os.write(3, a.key(fleet, host).encode())
PY
    chmod 600 "$L/agent.key"
    to "cat > /run/kiwi-agent-install.sh" < "$L/agent-install.sh" && to "bash /run/kiwi-agent-install.sh; rm -f /run/kiwi-agent-install.sh" < "$L/agent.key" >/dev/null \
        || { rm -f "$L/agent.key"; say "FAIL the machine agent on the node"; exit 1; }
    rm -f "$L/agent.key" "$L/agent-install.sh"
    ssh -o BatchMode=yes -o ProxyJump="$VMHOST" -o IdentitiesOnly=yes -i "$L/lab_ed25519" -o UserKnownHostsFile="$L/known_hosts" \
        -o ControlMaster=yes -o ControlPath="$L/tunnel.sock" -o ExitOnForwardFailure=yes -f -N \
        -R "127.0.0.1:$PORT:127.0.0.1:$PORT" "root@$NODE" || { say "FAIL the tunnel"; exit 1; }
    to "systemctl start kiwi-agent.service; sleep 2; journalctl -t kiwi-agent -n 3 --no-pager | tail -n 2"
    say "PASS the node's machine agent reports to the control node" ;;
login)
    # the control node opens the network with its password (a test value, on stdin), as after a restart or a push
    printf '%s\n' "${KPXE_CONTROL_PASSWORD:-kpxe-control-1}" | python3 -c '
import sys, urllib.request, urllib.parse, urllib.error
pw = sys.stdin.readline().rstrip("\n")
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None
req = urllib.request.Request(sys.argv[1] + "/login", data=urllib.parse.urlencode({"password": pw}).encode(), headers={"Origin": "null"})
try:
    print("status", urllib.request.build_opener(Stay).open(req, timeout=120).status); sys.exit(1)
except urllib.error.HTTPError as e:
    ok = e.code == 303 and e.headers.get("set-cookie")
    print("logged in" if ok else "NOT logged in: %s" % e.code); sys.exit(0 if ok else 1)
' "http://127.0.0.1:$PORT" ;;
mark)
    name=${2:?which machine}; shift 2
    yes=--yes; case " $* " in *" --cancel "*) yes= ;; esac
    lab "$top/bin/kiwi-server" netboot "$L/net/fleet.yaml" "$name" $yes --identity "$L/recovery.key" "$@" ;;
state)
    run=$(lab python3 -c "import sys; from kiwiserver import control; print(control.Control(sys.argv[1]).netboot_dir)" "$L/ctl/fleet.yaml" 2>/dev/null)
    say "the control node keeps: $(ls "$run" 2>/dev/null | tr '\n' ' ')"
    to "echo; podman exec kn-netboot python3 /usr/local/bin/netboot.py lines; echo; cat /var/lib/kiwi-server/agent/netboot 2>/dev/null; echo; journalctl -t kiwi-agent -n 8 --no-pager | cut -c1-220" ;;
down)
    podman rm -f kpxe-control >/dev/null 2>&1
    ssh -o ControlPath="$L/tunnel.sock" -O exit "root@$NODE" 2>/dev/null
    to "$(lab python3 -c 'from kiwiserver import machineagent as a; print(a.REMOVE)')" 2>/dev/null
    rm -f "$L/net/control/remote"
    lab "$top/bin/kiwi-server" secrets close "$L/ctl/fleet.yaml" >/dev/null 2>&1; rm -rf "$L/ctl"
    say "the control node is gone" ;;
*) echo "up, login, mark, state or down" >&2; exit 2 ;;
esac
