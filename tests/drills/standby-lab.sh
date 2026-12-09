#!/bin/bash
# A warm standby in the engine's lab (tests/drills/engine-lab.sh; recovery audit, 9 Dec 2026: the standby drill dated from
# before the engine): STANDBY keeps PART of ON ready (Warm standby… on the page: both applied, which machines that keep
# themselves current skipped before #602), its replica follows a marker within minutes, Switch over moves the part
# there with the marker, it stays while the machines fetch their pieces, and a switch back returns it (the machine it
# left keeps it ready from then on). Lab values only.
#
#   tests/drills/standby-lab.sh [PART ON STANDBY DATA_DIR]     (default: paste deb2 ctl, paste's volume privatebin_data)
#
# One PASS or FAIL line per check.
top=$(cd "$(dirname "$0")/../.." && pwd)
L=/run/user/1000/kiwi-lab
part=${1:-paste}; on_=${2:-deb2}; sb=${3:-ctl}
data=${4:-/var/lib/containers/storage/volumes/privatebin_data/_data}
declare -A ADDR=([gate]=192.168.122.250 [gateb]=192.168.122.251 [ctl]=10.79.0.20 [deb2]=10.79.0.21 [core1]=10.79.0.22 [arm1]=10.79.0.23)
lab() { bash "$top/tests/drills/engine-lab.sh" "$@"; }
on() { timeout 60 bash "$top/tests/drills/engine-lab.sh" on "${ADDR[$1]}" "$2" </dev/null 2>&1; }
say() { printf '\n=== %s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 (wanted $3, got $2)"; fi; }
runs() { on "$1" "sudo podman ps --format '{{.Names}}' | grep -qx kn-$part && echo yes || echo no" | tail -1; }
lab kiwi secrets unlock "$L/fleet.yaml" --identity "$L/recovery.key" </dev/null >/dev/null 2>&1
if [ -z "${KEEP_IMAGE:-}" ]; then
    say "control image from this checkout"; lab image 2>&1 | tail -1
    on ctl 'sudo systemctl restart kn-control; sleep 20; systemctl is-active kn-control' | tail -1
    lab login 2>&1 | tail -1
fi
say "$sb keeps $part of $on_ ready (the page's Warm standby…)"
lab walk "$top/tests/drills/walks/keep-ready.py" "$on_" "$part" "$sb" 2>&1 | tail -6
marker="standby-lab $(date +%s)"
on "$on_" "echo '$marker' | sudo tee $data/kiwi-standby-marker >/dev/null && echo put" | tail -1
got=""
for i in $(seq 1 18); do
    got=$(on "$sb" "sudo cat $data/kiwi-standby-marker 2>/dev/null" | tail -1)
    [ "$got" = "$marker" ] && break; sleep 10
done
check "the replica on $sb follows (within 3 minutes)" "$got" "$marker"
check "$part does not run on $sb before the switch" "$(runs "$sb")" no
say "Switch over (the page)"; lab walk "$top/tests/drills/walks/switch.py" "$on_" "$part" 2>&1 | tail -10
check "$part runs on $sb" "$(runs "$sb")" yes
check "$part no longer runs on $on_" "$(runs "$on_")" no
check "the marker is there" "$(on "$sb" "sudo cat $data/kiwi-standby-marker 2>/dev/null" | tail -1)" "$marker"
say "three minutes of pieces"; sleep 180
check "$part still on $sb" "$(runs "$sb")" yes
check "$part still not on $on_" "$(runs "$on_")" no
say "switch back ($on_ keeps it ready now)"; lab walk "$top/tests/drills/walks/switch.py" "$sb" "$part" 2>&1 | tail -8
check "$part runs on $on_ again" "$(runs "$on_")" yes
check "$part no longer runs on $sb" "$(runs "$sb")" no
check "the marker came back" "$(on "$on_" "sudo cat $data/kiwi-standby-marker 2>/dev/null" | tail -1)" "$marker"
say "done"
