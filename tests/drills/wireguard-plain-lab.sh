#!/usr/bin/env bash
# The lab's second master (gateb). Run with the control image on ctl and the control node open.
#   wireguard-plain-lab.sh look     its peers here and on gateb, their last handshakes
#   wireguard-plain-lab.sh add NAME a device on both masters, as the page adds one; 'drop NAME' takes it off
set -u
here=$(cd "$(dirname "$0")" && pwd)
LAB="bash $here/engine-lab.sh"
CTL=${LAB_CTL:-10.79.0.20}
M=${LAB_MASTER:-gateb}

py() {      # python in the control node's container, with the fleet loaded as f
    { printf 'import sys\nsys.path.insert(0, "/opt/kiwi-server/lib")\nfrom kiwiserver import cli, config, remote, wgplain\n'
      printf 'f = config.Fleet.load("/fleet/fleet.yaml")\nremote.configure(f.resolve_path("secrets/known_hosts"), cli.fleet_identities(f))\n'
      printf 'M = %s\n' "\"$M\""
      cat; } | timeout 300 $LAB on "$CTL" "cat > /tmp/wgp.py && sudo podman cp /tmp/wgp.py kn-control:/tmp/wgp.py && rm -f /tmp/wgp.py && sudo podman exec kn-control python3 /tmp/wgp.py"
}

case ${1:-} in
look)
    py <<'PY'
h = f.hosts[M]
peers = wgplain.Peers(f, h).clients()
print(len(peers), "peers:", ", ".join(sorted(c["name"] for c in peers)))
print(remote.run(remote.reach(h), "sudo sh -c 'podman inspect km-vpn-server --format \"{{.Config.Entrypoint}} {{.Config.Cmd}}\"; "
      "podman exec km-vpn-server wg show wg0 latest-handshakes | awk \"{print \\$2}\" | sort | uniq -c | head; "
      "podman exec km-vpn-server wg show wg0 peers | wc -l; "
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
    sed -n '2,4p' "$0"; exit 2 ;;
esac
