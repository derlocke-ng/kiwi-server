#!/usr/bin/env bash
# A newer OS image for a master in RAM (lib/kiwiserver/renew.py) on one libvirt VM without a disk, with a stand-in for the
# provider (scp-standin.py). A throwaway network; no machine of any other one is touched. Runs ON THE VM HOST: kiwi-server in
# a container of the control node's image (it has butane and coreos-installer), this checkout mounted read-only.
#
#   tests/drills/ram-renew-vm.sh WORKDIR
#   VM=kiwi-ram-renew  NET=kiwi-ram-renew  ADDRESS=192.168.158.10  GATEWAY=192.168.158.1  MEM=2048 (MiB)  CPUS=2  PORT=8099
#   IMAGE=localhost/kiwi-control:engine   REGISTRY=registry:2.8.3   STEPS="look update upload off attach on boot spoilt"
#   tests/drills/ram-renew-vm.sh WORKDIR down      the VM and the network it made, away again (WORKDIR stays)
#
# The master starts from the release before the newest one of the stream, then:
#   look      it says itself that a newer image is out (`status`)
#   update    `update`: the newer image, the same SSH host key, WireGuard key and address, one image left at the provider,
#             the downloads gone
#   upload, off, attach, on   ...again, and the process that does it is killed right after that call to the provider;
#             `watch --once`, as the control node runs it every minute, ends it
#   boot      ...and the VM loses its power while it starts from the new image
#   spoilt    a new image that does not start: back on the one before after 15 minutes, and said
# Every start pulls the master's container images again (its RAM is empty): from a store of the drill's on this host (WORKDIR/images,
# a registry that asks Docker Hub once), so they cross the line to the Internet at the first start only. Fedora's two live ISOs
# (1 GB each) come from its own server, checked by their signatures. WORKDIR takes about 8 GB, all steps about 90 minutes.
# The VM host's own work goes first: no start with less than 6 GB free or a load of 16, and a load that stays there for a minute
# ends the drill, the VM off.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=$(realpath -m "${1:?a folder on the VM host}")
VM=${VM:-kiwi-ram-renew} NET=${NET:-kiwi-ram-renew} ADDRESS=${ADDRESS:-192.168.158.10} GATEWAY=${GATEWAY:-192.168.158.1}
MEM=${MEM:-2048} CPUS=${CPUS:-2} PORT=${PORT:-8099} IMAGE=${IMAGE:-localhost/kiwi-control:engine} REGISTRY=${REGISTRY:-registry:2.8.3}
STEPS=${STEPS:-look update upload off attach on boot spoilt}
MAC=52:54:00:15:80:0a STREAM=stable FCOS=https://builds.coreos.fedoraproject.org
S=$W/store          # the provider's
virsh() { command virsh -c qemu:///system "$@"; }
say() { echo "$(date +%T) $*"; }
fail() { say "FAILED: $*"; exit 1; }

if [[ ${2:-} == down ]]; then       # only what this drill made: its marks are in WORKDIR
    if [[ -f $W/made-vm ]]; then virsh destroy "$VM" 2>/dev/null || true; virsh undefine "$VM" --nvram && rm -f "$W/made-vm"; fi
    if [[ -f $W/made-net ]]; then virsh net-destroy "$NET" || true; virsh net-undefine "$NET" && rm -f "$W/made-net"; fi
    exit 0
fi

room() { # before each start: the VM host's own work goes first
    local free load
    free=$(awk '/MemAvailable/ {print int($2 / 1048576)}' /proc/meminfo) load=$(cut -d. -f1 /proc/loadavg)
    ((free >= 6 && load < 16)) || fail "the VM host is busy: $free GB free, load $load"
}

watch_load() { # until the drill ends: a load that stays over 16 ends it, whatever it waits for
    local over=0
    while sleep 10; do
        if (($(cut -d. -f1 /proc/loadavg) >= 16)); then over=$((over + 1)); else over=0; fi
        ((over < 6)) && continue
        say "the VM host is busy (load $(cut -d' ' -f1 /proc/loadavg)): the drill stops"
        virsh destroy "$VM" >/dev/null 2>&1 || true
        docker kill "$VM-ks" >/dev/null 2>&1 || true
        kill -TERM $$
        return
    done
}

mkdir -p "$W"/{home,keys,cache,media,older,images} "$S/isos"
chmod 755 "$W" "$S" "$S/isos"; chmod 700 "$W"/{home,keys,cache,media,older}
echo "drill:x:$(id -u):$(id -g)::/w/home:/bin/sh" > "$W/passwd"          # (ssh asks who it runs as)

box() { # COMMAND... in the control image, as this user, without rights; the host's network, to reach the VM and the stand-in
    docker run --rm --name "$VM-ks" --network host --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
        -v "$ROOT":/src:ro -v "$W":/w -v "$W/passwd":/etc/passwd:ro -w /w -e HOME=/w/home -e KIWI_SERVER_HOME=/src \
        -e PYTHONPATH=/src/lib -e PYTHONDONTWRITEBYTECODE=1 -e KIWI_NETCUP_API="http://127.0.0.1:$PORT" -e KIWI_MEDIA_DIR=/w/media \
        -e KIWI_SERVER_CACHE=/w/cache --entrypoint "$1" "$IMAGE" "${@:2}"
}
ks() { box /src/bin/kiwi-server "$@"; }
vm() { # COMMAND (without single quotes) as root there; it must show the host key the image carries
    ssh -n -o BatchMode=yes -o ConnectTimeout=5 -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$W/pinned" -i "$W/keys/admin" "core@$ADDRESS" "sudo sh -c '$1'" 2>/dev/null
}
release() { vm '. /etc/os-release; echo $OSTREE_VERSION'; }
ready() { vm "test -f /var/lib/kiwi-server/role.done"; }
wg_key() { vm "podman exec km-vpn-server wg show all public-key"; }
record() { # how far the network says the change of its image is, "" when none is under way
    python3 - "$W/.kiwi-state.json" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as fh:
        rec = (json.load(fh).get("os_image") or {}).get("trifle")
except (OSError, ValueError):
    rec = None
print("%s, %s" % (rec["phase"], rec["new"]) if rec else "")
PY
}

until_ready() { # RELEASE: `watch --once` as the control node runs it, until the master runs this release with its role
    local i
    for ((i = 0; i < 90; i++)); do
        ks watch fleet.yaml trifle --once >> "$W/watch.log" 2>&1 || true
        if [[ $(release) == "$1" ]] && ready && [[ -z $(record) ]]; then return 0; fi
        sleep 20
    done
    fail "not on $1 with its role after half an hour: $(release || echo no answer), $W/watch.log"
}

check() { # RELEASE: the master is itself, and the provider holds one image
    [[ $(release) == "$1" ]] || fail "it runs $(release), not $1"
    [[ $(wg_key) == "$KEY" ]] || fail "its WireGuard key changed"
    vm "ip -4 -o addr" | grep -q " $ADDRESS/" || fail "its address changed"
    vm "kiwi-stack verify" >/dev/null || fail "its stack is not up"
    [[ -z $(vm "lsblk -dno NAME,TYPE | grep -w disk") ]] || fail "the VM has a disk"
    [[ $(ls "$S/isos") == "$(cat "$S/attached")" ]] || fail "at the provider: $(ls "$S/isos" | tr '\n' ' '), attached: $(cat "$S/attached")"
    [[ -z $(record) ]] || fail "the network still notes a change under way: $(record)"
}

start_older() { # the master as it would be weeks later: on the older image, the only one at the provider
    virsh destroy "$VM" >/dev/null 2>&1 || true
    rm -f "$S"/isos/* "$S/hold" "$S/held" "$S/spoil"
    cp "$W/older/trifle.iso" "$S/isos/older.iso"; chmod 644 "$S/isos/older.iso"; echo -n older.iso > "$S/attached"
    virsh change-media "$VM" sda "$S/isos/older.iso" --update --config >/dev/null
    room; virsh start "$VM" >/dev/null
    until_ready "$OLD"
}

update() { # with the newer stock image at hand, as if it had just been fetched: a gigabyte, and seven updates here
    ln -f "older/$(stock "$NEW")" cache/; ln -f "older/$(stock "$NEW").sig" cache/
    ks update fleet.yaml trifle >> "$W/update.log" 2>&1
}

cut_after() { # CALL: the process that does the update is killed right after this call to the provider was done
    local job i
    rm -f "$S/held"; echo -n "$1" > "$S/hold"
    update & job=$!
    for ((i = 0; i < 900; i++)); do
        [[ -e $S/held ]] && break
        kill -0 $job 2>/dev/null || fail "the update ended before \"$1\": $W/update.log"
        sleep 2
    done
    [[ -e $S/held ]] || fail "no \"$1\" within half an hour"
    docker kill "$VM-ks" >/dev/null; wait $job || true
    rm -f "$S/hold" "$S/held"
    say "  killed after \"$1\"; the network remembers: $(record)"
}

# ---- the network, the older image, the VM -------------------------------------------------------------------------------
cd "$W"
[[ -f keys/admin ]] || ssh-keygen -q -t ed25519 -N "" -C kiwi-ram-renew -f keys/admin
mkdir -p -m 700 secrets
[[ -f secrets/ssh_ca ]] || ssh-keygen -q -t ed25519 -N "" -C "kiwi ssh ca (home)" -f secrets/ssh_ca
echo '{"refresh_token": "drill"}' > secrets/netcup.token; chmod 600 secrets/netcup.token
cat > fleet.yaml <<EOF
# a throwaway network for tests/drills/ram-renew-vm.sh
defaults:
  target: coreos-ram
  role: bare
  domain: home
  admin: { user: core, ssh_keys: [keys/admin.pub] }
  backup: { hosts: [] }
  coreos:
    stream: $STREAM
    files:          # (after the role's own file, whose mirrors are asked with TLS)
      - path: /etc/containers/registries.conf.d/60-drill.conf
        contents: |
          [[registry]]
          prefix = "docker.io"
          location = "docker.io"
          [[registry.mirror]]
          location = "$GATEWAY:5000"
          insecure = true
hosts:
  trifle:
    role: master
    vps: { server: 7 }
    master:
      modules: [vpn-server, dns, reverse-proxy]
      vpn-server: { wg_host: $ADDRESS }
      dns: { mullvad_socks: false }
EOF
ks validate fleet.yaml || fail "the fleet file"

read -r OLD NEW < <(python3 - "$FCOS" "$STREAM" <<'PY'
import json, sys, urllib.request
base, stream = sys.argv[1:]
def get(path):
    with urllib.request.urlopen(base + path, timeout=60) as r:
        return json.load(r)
new = get("/streams/%s.json" % stream)["architectures"]["x86_64"]["artifacts"]["metal"]["release"]
num = lambda v: [int(x) for x in v.split(".")]
older = [r["version"] for r in get("/prod/streams/%s/releases.json" % stream)["releases"] if num(r["version"]) < num(new)]
print(max(older, key=num), new)
PY
)
[[ -n ${NEW:-} ]] || fail "Fedora's list of releases did not come"
say "from $OLD to $NEW"
stock() { echo "fedora-coreos-$1-live-iso.x86_64.iso"; }
for v in "$OLD" "$NEW"; do          # (coreos-installer checks the signature, and keeps no file that is not whole)
    [[ -f older/$(stock "$v") ]] || box coreos-installer download -C older --fetch-retries 5 \
        --image-url "$FCOS/prod/streams/$STREAM/builds/$v/x86_64/$(stock "$v")" 2>&1 | grep -v "^Read disk"
done
ks render fleet.yaml trifle --no-backup -o out >/dev/null
rm -f older/trifle.iso
box coreos-installer iso customize --live-ignition out/trifle/trifle.ign -o older/trifle.iso "older/$(stock "$OLD")"
echo "$ADDRESS $(cut -d' ' -f1,2 secrets/ram/trifle/ssh_host_ed25519_key.pub)" > pinned

if ! virsh net-info "$NET" >/dev/null 2>&1; then
    cat > net.xml <<EOF
<network><name>$NET</name><forward mode='nat'/><bridge name='virbr-kramr' stp='on' delay='0'/>
<ip address='$GATEWAY' netmask='255.255.255.0'><dhcp><range start='${GATEWAY%.*}.100' end='${GATEWAY%.*}.120'/><host mac='$MAC' ip='$ADDRESS'/></dhcp></ip></network>
EOF
    virsh net-define net.xml; touch made-net; virsh net-start "$NET"
fi
if ! virsh dominfo "$VM" >/dev/null 2>&1; then
    cp older/trifle.iso "$S/isos/older.iso"; chmod 644 "$S/isos/older.iso"
    virt-install --connect qemu:///system --name "$VM" --memory "$MEM" --vcpus "$CPUS" --cpu host-passthrough --osinfo detect=on,require=off \
        --boot uefi --disk "path=$S/isos/older.iso,device=cdrom,bus=sata,target.dev=sda" --network "network=$NET,mac=$MAC,model=virtio" \
        --graphics none --noautoconsole --import --print-xml 1 > vm.xml
    virsh define vm.xml >/dev/null; touch made-vm
fi
[[ -f made-vm ]] || fail "there is a VM $VM that this drill did not make"

docker run -d --rm --name "$VM-store" --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
    -p "$GATEWAY:5000:5000" -v "$W/images":/var/lib/registry -e REGISTRY_PROXY_REMOTEURL=https://registry-1.docker.io \
    -e OTEL_TRACES_EXPORTER=none "$REGISTRY" >/dev/null
python3 "$ROOT/tests/drills/scp-standin.py" --vm "$VM" --address "$ADDRESS" --dir "$S" --port "$PORT" & STANDIN=$!
watch_load & LOAD=$!
end() { # nothing goes on running: the stand-in, a kiwi-server, the images' store, the VM
    trap - EXIT TERM INT
    kill $STANDIN $LOAD 2>/dev/null || true
    docker kill "$VM-ks" >/dev/null 2>&1 || true
    docker kill "$VM-store" >/dev/null 2>&1 || true
    virsh destroy "$VM" >/dev/null 2>&1 || true
}
trap end EXIT
trap 'end; exit 1' TERM INT

# ---- the steps ----------------------------------------------------------------------------------------------------------
say "the master starts from $OLD"
start_older
stored() { du -sm "$W/images" | cut -f1; }
FIRST=$(stored)
((FIRST > 20)) || fail "the VM did not fetch its images through the store on this host: every start would fetch them again"
say "its container images: $FIRST MB, kept on this host"
KEY=$(wg_key); [[ -n $KEY ]] || fail "it says no WireGuard key"
check "$OLD"
for step in $STEPS; do
    [[ $(release) == "$OLD" ]] || start_older
    began=$(date +%s)
    say "$step"
    case $step in
    look)
        ks status fleet.yaml trifle > look.txt; sleep 45
        ks status fleet.yaml trifle > look.txt
        grep -q "OS image $OLD" look.txt && grep -q "a newer OS image is out ($NEW)\|$NEW is out" look.txt || fail "it does not say it: $W/look.txt" ;;
    update)
        update || fail "the update: $W/update.log"
        check "$NEW"
        [[ -z $(find cache media -name '*.iso*') ]] || fail "it left its downloads behind: $(find cache media -name '*.iso*')" ;;
    upload)
        cut_after upload; until_ready "$OLD"; check "$OLD"
        update || fail "the update after it: $W/update.log"
        check "$NEW" ;;
    off|attach|on)
        cut_after "$step"; until_ready "$NEW"; check "$NEW" ;;
    boot)
        cut_after on; sleep 15; virsh destroy "$VM" >/dev/null; say "  the power went while it started"
        until_ready "$NEW"; check "$NEW" ;;
    spoilt)
        touch "$S/spoil"
        if update; then fail "an image that does not start counted as an update"; fi
        until_ready "$OLD"; check "$OLD"
        ks status fleet.yaml trifle > spoilt.txt
        grep -q "OS image $NEW did not work there" spoilt.txt || fail "status does not say it: $W/spoilt.txt" ;;
    *) fail "no step $step" ;;
    esac
    say "$step: passed in $(($(date +%s) - began)) s"
done
say "passed: $STEPS ($W); container images fetched after the first start: $(($(stored) - FIRST)) MB"
