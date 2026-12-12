#!/usr/bin/env bash
# The lab's second master (gateb) switched from wg-easy to plain WireGuard and back (docs/design/wireguard-plain.md).
# Run from a checkout whose control image is on ctl (engine-lab.sh image) and whose control node is open (login).
#
#   wireguard-plain-lab.sh keep     gateb's wg-easy state into the network's copy (every peer, also one added on its page)
#   wireguard-plain-lab.sh plain    vpn-server's wg_easy off for gateb, in the control node's fleet
#   wireguard-plain-lab.sh easy     and on again
#   wireguard-plain-lab.sh look     on gateb: what runs, its peers, their last handshakes, the 51821 port
#   wireguard-plain-lab.sh add NAME a device on both masters, as the page adds one; `drop NAME` takes it off
set -u
here=$(cd "$(dirname "$0")" && pwd)
LAB="bash $here/engine-lab.sh"
CTL=${LAB_CTL:-10.79.0.20}
M=${LAB_MASTER:-gateb}

py() {      # python in the control node's container, with the fleet loaded as f and the control as c
    { printf 'import sys, json\nsys.path.insert(0, "/opt/kiwi-server/lib")\nfrom kiwiserver import cli, config, remote, backup, wgplain\n'
      printf 'f = config.Fleet.load("/fleet/fleet.yaml")\nremote.configure(f.resolve_path("secrets/known_hosts"), cli.fleet_identities(f))\n'
      printf 'M = %s\n' "\"$M\""
      cat; } | timeout 300 $LAB on "$CTL" "cat > /tmp/wgp.py && sudo podman cp /tmp/wgp.py kn-control:/tmp/wgp.py && rm -f /tmp/wgp.py && sudo podman exec kn-control python3 /tmp/wgp.py"
}

case ${1:-} in
keep)
    py <<'PY'
h = f.hosts[M]
print("kept anew" if backup.keep_wireguard(h, remote.reach(h)) else "the copy had it already")
st = json.load(open(f.resolve_path("secrets/wg-easy/%s.json" % M)))
print(len(st["clients"]), "peers:", ", ".join(sorted(c["name"] for c in st["clients"].values())))
PY
    ;;
plain|easy)
    want=$([ "$1" = plain ] && echo false || echo true)
    py <<PY
import os, yaml
from kiwiserver import util
path = os.path.realpath(f.path)          # (in RAM on a control node: the file, never a copy beside the link)
text = open(path).read()
data = yaml.safe_load(text)
vs = data["hosts"][M].setdefault("master", {}).setdefault("vpn-server", {})
vs["wg_easy"] = $( [ "$want" = false ] && echo False || echo True )
util.write_text(path + ".new", yaml.safe_dump(data, sort_keys=False), 0o600)
try:
    config.Fleet.load(path + ".new")      # (it still loads: else nothing is written)
except Exception:
    os.remove(path + ".new")
    raise
os.replace(path + ".new", path)
print("wg_easy of", M, "is now", vs["wg_easy"])
PY
    ;;
look)
    py <<'PY'
h = f.hosts[M]
print(remote.run(remote.reach(h), "sudo sh -c 'podman inspect km-vpn-server --format \"{{.Config.Entrypoint}} {{.Config.Cmd}}\"; "
      "podman exec km-vpn-server wg show wg0 latest-handshakes | awk \"{print \\$2}\" | sort | uniq -c | head; "
      "podman exec km-vpn-server wg show wg0 peers | wc -l; ss -ltn | grep -c 51821 || true; "
      "podman logs --tail 5 km-vpn-server 2>&1'").decode(errors="replace"))
PY
    ;;
add|drop)
    name=${2:?a device name}
    py <<PY
args = ["device", "add" if "$1" == "add" else "remove", f.path, "$name"]
print("exit", cli.main(args))
PY
    ;;
*)
    sed -n '2,12p' "$0"; exit 2 ;;
esac
