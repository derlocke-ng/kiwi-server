#!/bin/bash
# A part with data moves between two machines of the engine's lab (tests/drills/engine-lab.sh), through the control
# node (recovery audit, 9 Dec 2026): `move` on this computer goes there as a job; the part must run on the new machine
# with a marker from its data, not on the old one, and stay so while both machines fetch their pieces (the engine
# must not bring it back); then it moves back. Lab values only.
#
#   tests/drills/move-lab.sh [PART FROM TO DATA_DIR]     (default: paste deb2 ctl, paste's volume privatebin_data)
#
# The machine it goes to needs the backup app (the data comes over through it): the drill gives ctl one, backing up
# to core1, and pushes that to the control node first. One PASS or FAIL line per check.
top=$(cd "$(dirname "$0")/../.." && pwd)
L=/run/user/1000/kiwi-lab
F=$L/fleet.yaml
part=${1:-paste}; from=${2:-deb2}; to=${3:-ctl}
data=${4:-/var/lib/containers/storage/volumes/privatebin_data/_data}
declare -A ADDR=([gate]=192.168.122.250 [gateb]=192.168.122.251 [ctl]=10.79.0.20 [deb2]=10.79.0.21 [core1]=10.79.0.22 [arm1]=10.79.0.23)
lab() { bash "$top/tests/drills/engine-lab.sh" "$@"; }
on() { timeout 60 bash "$top/tests/drills/engine-lab.sh" on "${ADDR[$1]}" "$2" </dev/null 2>&1; }
say() { printf '\n=== %s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 (wanted $3, got $2)"; fi; }
runs() { on "$1" "sudo podman ps --format '{{.Names}}' | grep -qx kn-$part && echo yes || echo no" | tail -1; }
lab kiwi secrets unlock "$F" --identity "$L/recovery.key" </dev/null >/dev/null 2>&1
if [ -z "${KEEP_IMAGE:-}" ]; then        # the control node on this checkout
    say "control image from this checkout"; lab image 2>&1 | tail -1
    on ctl 'sudo systemctl restart kn-control; sleep 20; systemctl is-active kn-control' | tail -1
    lab login 2>&1 | tail -1
fi
if ! python3 -c "import sys,yaml; h=yaml.safe_load(open('$F'))['hosts']['$to']['node']; sys.exit(0 if 'backup' in h.get('modules',[]) else 1)"; then
    say "$to gets the backup app (to core1), pushed to the control node"
    python3 - "$F" "$to" <<'PY'
import sys
import yaml
path, name = sys.argv[1], sys.argv[2]
d = yaml.safe_load(open(path))
n = d["hosts"][name]["node"]
n["modules"] = list(n.get("modules") or []) + ["backup"]
n["backup"] = {"servers": ["https://backup.core1.lab"]}
open(path, "w").write(yaml.safe_dump(d, sort_keys=False))
PY
    lab kiwi control push "$F" </dev/null 2>&1 | tail -3
    for i in $(seq 1 20); do [ "$(on "$to" "systemctl is-enabled kn-backup.timer 2>/dev/null" | tail -1)" = enabled ] && break; sleep 20; done
    check "$to has the backup app (from its pieces)" "$(on "$to" "systemctl is-enabled kn-backup.timer 2>/dev/null" | tail -1)" enabled
fi
marker="move-lab $(date +%s)"
say "marker into $part's data on $from"
on "$from" "echo '$marker' | sudo tee $data/kiwi-move-marker >/dev/null && echo put" | tail -1
say "the plan"; lab kiwi move "$F" "$part" "$from" "$to" </dev/null 2>&1 | tail -8
say "the move (goes to the control node)"; lab kiwi move "$F" "$part" "$from" "$to" --yes </dev/null 2>&1 | tail -12
check "$part runs on $to" "$(runs "$to")" yes
check "$part no longer runs on $from" "$(runs "$from")" no
check "the marker came over" "$(on "$to" "sudo cat $data/kiwi-move-marker 2>/dev/null" | tail -1)" "$marker"
say "three minutes of pieces: nothing brings it back"
sleep 180
check "$part still on $to" "$(runs "$to")" yes
check "$part still not on $from" "$(runs "$from")" no
say "back: $to -> $from"; lab kiwi move "$F" "$part" "$to" "$from" --yes </dev/null 2>&1 | tail -6
check "$part runs on $from again" "$(runs "$from")" yes
check "$part no longer runs on $to" "$(runs "$to")" no
check "the marker came back" "$(on "$from" "sudo cat $data/kiwi-move-marker 2>/dev/null" | tail -1)" "$marker"
say "done"
