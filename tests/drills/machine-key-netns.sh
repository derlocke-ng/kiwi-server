#!/bin/bash
# The rotation of a machine's own WireGuard key with the real parts (docs/design/rotate-machine-keys.md): kiwi-stack's
# library and key script, mesh.sh under systemd-networkd, vpn-server's run.sh and the kernel's WireGuard. No network and
# no machine: a container with systemd, its master in a network namespace.
#
#   tests/drills/machine-key-netns.sh IMAGE [LIB.SH] [MODULES]
#
# IMAGE: any image with systemd (networkd), wireguard-tools, iproute, iputils, openssl and python3-jinja2, e.g. Fedora's.
# Without LIB.SH and MODULES: the ones this tree carries. A few minutes at most.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=$1 lib=${2:-roles/common/lib.sh} mods=${3:-modules}
w=$(mktemp -d "${TMPDIR:-/var/tmp}/machine-key.XXXXXX"); name=kiwi-machine-key-$$
trap 'podman rm -f "$name" >/dev/null 2>&1; rm -rf "$w"' EXIT
cp "$lib" "$w/lib.sh"; cp "$mods/mesh/mesh.sh.j2" "$mods/vpn-server/run.sh.j2" tests/drills/machine-key-inside.sh "$w/"
podman run --rm --network none -v "$w":/lab:z --entrypoint python3 "$image" -c '
import jinja2
for name in ("mesh.sh", "run.sh"):
    t = jinja2.Environment(trim_blocks=True, lstrip_blocks=True).from_string(open("/lab/%s.j2" % name).read())
    open("/lab/" + name, "w").write(t.render(modules=[], docker_dir="/srv/stack", mesh_a="10.8.0.0/16", mesh_b="", wg_mtu=1420))'
podman run -d --name "$name" --systemd=always --privileged --network none -v "$w":/lab:z --entrypoint /sbin/init "$image" >/dev/null
sleep 4
podman exec "$name" bash /lab/machine-key-inside.sh
