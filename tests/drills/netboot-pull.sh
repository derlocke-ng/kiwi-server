#!/usr/bin/env bash
# Netboot with a control node (docs/design/local-first.md, 2; engine.md: machines pull): the control node makes a
# machine's installer and keeps it in RAM; the netboot node's machine agent learns of it with the answer to its
# report, fetches it (signed for it, sealed with its key) and hands it to the netboot app; once the app holds it,
# the control node lets it go. Runs beside netboot-vm.sh's lab, whose node must be the encrypted one:
# kiwi-server hands other machines' installers only to a node whose disk is encrypted and bound to Tang servers
# (NODE_OS=coreos netboot-vm.sh up).
#
#   netboot-pull.sh net                the lab network in RAM (KPXE_DIR/net): its fleet (node, pxe1), a secret store
#                                      (its recovery key in KPXE_DIR/recovery.key), its CA and the netboot app's
#                                      certificate, put onto the node; a copy of this checkout with kiwi-modules'
#                                      netboot module in it (KPXE_DIR/ks, KIWI_MODULES: a kiwi-modules checkout)
#   netboot-pull.sh up                 the control node on the netboot node (kiwi-server serve from that copy in the
#                                      control image, which goes there from this computer), 127.0.0.1 only and
#                                      forwarded here; the node's machine agent reporting to it; the lab network's
#                                      folder joined to it
#   netboot-pull.sh seed               Fedora CoreOS's live PXE files, fetched once by the control node (Fedora's
#                                      signatures checked) and handed to the netboot app as checked shared files
#   netboot-pull.sh login              the control node opens the network with its (test) password
#   netboot-pull.sh mark NAME [ARGS]   kiwi-server netboot NET NAME --yes ARGS from the lab network's folder, as a
#                                      controller: a job on the control node (e.g. --restart, or --cancel without --yes)
#   netboot-pull.sh state              what the control node keeps and has on its disk, what the netboot app holds,
#                                      its agent's words, the control node's audit log
#   netboot-pull.sh down               the control node and its files off the node, the forward closed
#
# Lab traps: the control password is a test value (kpxe-control-1). Nothing of the lab on this computer's disk:
# KPXE_DIR is in RAM, kiwi-server runs with its own XDG_CONFIG_HOME and a secret-tool that always fails. Downloads
# happen on the node only: Fedora CoreOS's stream and its live PXE files (once).
set -u
L=${KPXE_DIR:-/run/user/1000/kpxe}
VMHOST=${VMHOST:-sh3}
PORT=${KPXE_CONTROL_PORT:-18741}
NODE=10.81.0.10
IMAGE=${CONTROL_IMAGE:-ghcr.io/derlocke-ng/kiwi-server-control:2}
top=$(cd "$(dirname "$0")/../.." && pwd)
MODS=${KIWI_MODULES:-$(cd "$top/../kiwi-modules" 2>/dev/null && pwd)}
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
lab() { env -u DISPLAY -u WAYLAND_DISPLAY XDG_CONFIG_HOME="$L/config" PATH="$L/bin:$PATH" KIWI_SSH_JUMP="$VMHOST" \
            PYTHONPATH="$L/ks/lib" KIWI_SERVER_HOME="$L/ks" "$@"; }
to() { ssh -o BatchMode=yes -o ConnectTimeout=15 -o ProxyJump="$VMHOST" -o IdentitiesOnly=yes -i "$L/lab_ed25519" \
           -o UserKnownHostsFile="$L/known_hosts" -o StrictHostKeyChecking=accept-new "root@$NODE" "$@"; }

case ${1:-} in
net)
    [ -f "$L/lab_ed25519.pub" ] || { echo "no lab key in $L: netboot-vm.sh up first" >&2; exit 1; }
    [ -d "$MODS/modules/netboot" ] || { echo "no kiwi-modules checkout with modules/netboot at $MODS (KIWI_MODULES)" >&2; exit 2; }
    rm -rf "$L/net" "$L/ks" "$L/recovery.key"
    mkdir -p "$L/net" "$L/bin" "$L/config" "$L/ks"
    printf '#!/bin/sh\nexit 1\n' > "$L/bin/secret-tool"; chmod 0755 "$L/bin/secret-tool"
    (cd "$top" && tar --exclude=__pycache__ -cf - bin lib roles modules data examples kiwi.manifest) | tar -xf - -C "$L/ks"
    cp -r "$MODS/modules/netboot" "$L/ks/modules/"
    cat > "$L/net/fleet.yaml" <<EOF
# the netboot lab (tests/drills/netboot-pull.sh): a node with the netboot app and a machine it installs
defaults:
  target: coreos
  role: bare
  domain: kpxe
  timezone: UTC
  admin: { user: core, ssh_keys: ["$(cat "$L/lab_ed25519.pub")"] }
  network: { dhcp: true }
  tls: { auto: true, ca_dir: secrets/ca, name_constraints: [kpxe] }
hosts:
  node:
    role: node
    network: { dhcp: false, address: $NODE/24, gateway: 10.81.0.1, dns: [10.81.0.1] }
    unlock: { rings: [lab], threshold: 1 }
    node: { modules: [netboot] }
  pxe1:
    network: { mac: "52:54:00:81:00:21" }
    disk: auto
    coreos: { console: "ttyS0,115200n8" }
EOF
    chmod 0600 "$L/net/fleet.yaml"
    # its CA, and the netboot app's certificate for its LAN address, as a render issues it (fill_netboot); in RAM
    lab python3 - "$L/net/fleet.yaml" "$L/net" <<'PY' || { say "FAIL the netboot app's certificate"; exit 1; }
import os, sys
from kiwiserver import certs, config, util
fleet = config.Fleet.load(sys.argv[1])
node = fleet.hosts["node"]
key, full = certs.ensure_names_cert(fleet.resolve_path("secrets/ca"), "%s.netboot" % node.hostname, ["10.81.0.10", node.hostname],
                                    name_constraints=["kpxe"])
for src, dst in ((full, "netboot-fullchain.pem"), (key, "netboot-privkey.pem")):
    util.write_bytes(os.path.join(sys.argv[2], dst), util.read_bytes(src), 0o600)
PY
    # then the store: the network's secrets/ (the CA so far) into it, opened in RAM
    out=$(lab "$L/ks/bin/kiwi-server" secrets init "$L/net/fleet.yaml" 2>&1) || { printf '%s\n' "$out" | tail -n 3; say "FAIL the secret store"; exit 1; }
    (umask 077; printf '%s\n' "$out" | grep -o 'AGE-SECRET-KEY-1[A-Z0-9]*' | head -n 1 > "$L/recovery.key")
    [ -s "$L/recovery.key" ] || { say "FAIL no recovery key"; exit 1; }
    "$(dirname "$0")/netboot-vm.sh" tls "$L/net/netboot-fullchain.pem" "$L/net/netboot-privkey.pem" "$VMHOST" || exit 1
    rm -f "$L/net/netboot-fullchain.pem" "$L/net/netboot-privkey.pem"
    lab "$L/ks/bin/kiwi-server" validate "$L/net/fleet.yaml" || { say "FAIL the lab network does not validate"; exit 1; }
    say "PASS the lab network in $L/net (its store opens with $L/recovery.key)" ;;
up)
    [ -f "$L/net/fleet.yaml" ] && [ -f "$L/recovery.key" ] || { echo "no lab network in $L/net: netboot-pull.sh net" >&2; exit 1; }
    lab "$L/ks/bin/kiwi-server" secrets open "$L/net/fleet.yaml" --identity "$L/recovery.key" --for 0 >/dev/null || { say "FAIL opening the store"; exit 1; }
    printf '%s\n' "${KPXE_CONTROL_PASSWORD:-kpxe-control-1}" | lab "$L/ks/bin/kiwi-server" serve "$L/net/fleet.yaml" --set-password >/dev/null \
        || { say "FAIL its control password"; exit 1; }
    # the code, the image and the network's encrypted files onto the node (its disk is in LUKS)
    tar -C "$L/ks" -cf - . | to "rm -rf /root/ks && mkdir -p /root/ks && tar -xf - -C /root/ks" || { say "FAIL the code onto the node"; exit 1; }
    if ! to "podman image exists $IMAGE"; then
        podman save "$IMAGE" | to "podman load -q" >/dev/null || { say "FAIL the control image onto the node"; exit 1; }
    fi
    to "podman rm -f kpxe-control >/dev/null 2>&1; rm -rf /root/ctl; mkdir -p -m 0700 /root/ctl/control /root/ctl/config /var/cache/kiwi"
    tar -C "$L/net" -cf - fleet.yaml secrets.age secrets.recipients control/salt | to "tar -xf - -C /root/ctl" || { say "FAIL the network onto the node"; exit 1; }
    to "podman run -d --name kpxe-control --network host --security-opt label=disable -v /root/ks:/ks:ro -v /root/ctl:/ctl \
        -v /var/cache/kiwi:/cache --tmpfs /run/kiwi:mode=0700 -e KIWI_SERVER_HOME=/ks -e PYTHONPATH=/ks/lib -e KIWI_SERVER_CACHE=/cache \
        -e XDG_CONFIG_HOME=/ctl/config -e XDG_RUNTIME_DIR=/run/kiwi -e KIWI_CONTROL_HOST=none -e HOME=/ctl \
        --entrypoint python3 $IMAGE -m kiwiserver serve /ctl/fleet.yaml --listen 127.0.0.1:$PORT --status-minutes 600 >/dev/null" \
        || { say "FAIL the control node"; exit 1; }
    ssh -o ControlPath="$L/forward.sock" -O exit "root@$NODE" 2>/dev/null
    ssh -o BatchMode=yes -o ProxyJump="$VMHOST" -o IdentitiesOnly=yes -i "$L/lab_ed25519" -o UserKnownHostsFile="$L/known_hosts" \
        -o ControlMaster=yes -o ControlPath="$L/forward.sock" -o ExitOnForwardFailure=yes -f -N \
        -L "127.0.0.1:$PORT:127.0.0.1:$PORT" "root@$NODE" || { say "FAIL the forward"; exit 1; }
    n=60; until curl -fsS -o /dev/null "http://127.0.0.1:$PORT/login" 2>/dev/null; do
        n=$((n - 1)); [ $n -gt 0 ] || { to "podman logs --tail 5 kpxe-control"; say "FAIL the control node did not start"; exit 1; }; sleep 2
    done
    say "PASS the control node answers on the node (container kpxe-control), here at http://127.0.0.1:$PORT"
    "$0" login || exit 1
    # the netboot node's machine agent, as an apply puts it there, reporting to the control node beside it
    lab python3 - "$L/net/fleet.yaml" "http://127.0.0.1:$PORT" > "$L/agent-install.sh" 3> "$L/agent.key" <<'PY'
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
    # (made the network's seed, which the agents' keys come from: it goes to the control node with the push)
    printf '{"url": "http://127.0.0.1:%s", "name": "recovery", "store": "kpxe-lab"}\n' "$PORT" > "$L/net/control/remote"
    lab "$L/ks/bin/kiwi-server" control push "$L/net/fleet.yaml" --force --identity "$L/recovery.key" >/dev/null \
        || { say "FAIL the first push"; exit 1; }
    to "cat > /run/kiwi-agent-install.sh" < "$L/agent-install.sh" && to "bash /run/kiwi-agent-install.sh; rm -f /run/kiwi-agent-install.sh" < "$L/agent.key" >/dev/null \
        || { rm -f "$L/agent.key" "$L/agent-install.sh"; say "FAIL the machine agent on the node"; exit 1; }
    rm -f "$L/agent.key" "$L/agent-install.sh"
    said=$(to "systemctl start kiwi-agent.service; sleep 3; journalctl -t kiwi-agent -n 1 --no-pager -o cat")
    case $said in *": 200") say "PASS the node's machine agent reports to the control node" ;;
    *) say "FAIL the node's machine agent: $said"; exit 1 ;; esac ;;
seed)
    # once, by the control node: coreos-installer download checks Fedora's signatures (the job does the same and
    # finds them there); then the netboot app gets them as shared files it checked, so it fetches nothing again
    to "set -e
        podman exec kpxe-control coreos-installer download -s stable -p metal -f pxe -C /cache --fetch-retries 3 >/dev/null
        podman exec kpxe-control python3 -c 'import json, urllib.request
d = json.load(urllib.request.urlopen(\"https://builds.coreos.fedoraproject.org/streams/stable.json\", timeout=60))
for a in d[\"architectures\"][\"x86_64\"][\"artifacts\"][\"metal\"][\"formats\"][\"pxe\"].values():
    print(a[\"location\"], a[\"sha256\"])' > /run/kpxe-pxe.list
        while read -r url sum; do
            rel=\${url#https://}; f=/var/cache/kiwi/\${url##*/}
            [ \"\$(sha256sum \"\$f\" | cut -d' ' -f1)\" = \"\$sum\" ] || { echo \"\$f: not the stream's checksum\"; exit 1; }
            mkdir -p \"/srv/kiwi/kn-netboot/files/\${rel%/*}\"
            cp \"\$f\" \"/srv/kiwi/kn-netboot/files/\$rel\"; echo \"\$sum\" > \"/srv/kiwi/kn-netboot/files/\$rel.sha256\"
            echo \"\${url##*/}: signed by Fedora, \$sum\"
        done < /run/kpxe-pxe.list; rm -f /run/kpxe-pxe.list" || { say "FAIL the live PXE files"; exit 1; }
    say "PASS Fedora CoreOS's live PXE files on the node, once" ;;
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
    lab "$L/ks/bin/kiwi-server" netboot "$L/net/fleet.yaml" "$name" $yes --identity "$L/recovery.key" "$@" ;;
state)
    to "echo \"the control node keeps (RAM): \$(podman exec kpxe-control sh -c 'ls /run/kiwi/kiwi-control-*/netboot 2>/dev/null' | tr '\n' ' ')\"
        echo \"its record (disk): \$(ls /root/ctl/control/netboot 2>/dev/null | tr '\n' ' ')\"
        echo; echo 'the netboot app:'; podman exec kn-netboot python3 /usr/local/bin/netboot.py lines
        echo; echo 'the agent notes:'; cat /var/lib/kiwi-server/agent/netboot 2>/dev/null; cat /var/lib/kiwi-server/agent/netboot.failed 2>/dev/null
        echo; journalctl -t kiwi-agent -n 6 --no-pager -o cat | cut -c1-200
        echo; echo 'the audit log:'; tail -n 6 /root/ctl/control/audit.jsonl 2>/dev/null | cut -c1-260" ;;
down)
    to "podman rm -f kpxe-control >/dev/null 2>&1; rm -rf /root/ctl /root/ks /var/cache/kiwi" 2>/dev/null
    to "$(lab python3 -c 'from kiwiserver import machineagent as a; print(a.REMOVE)')" 2>/dev/null
    ssh -o ControlPath="$L/forward.sock" -O exit "root@$NODE" 2>/dev/null
    rm -f "$L/net/control/remote"
    lab "$L/ks/bin/kiwi-server" secrets close "$L/net/fleet.yaml" >/dev/null 2>&1
    say "the control node is gone from the node" ;;
*) echo "net, up, seed, login, mark, state or down" >&2; exit 2 ;;
esac
