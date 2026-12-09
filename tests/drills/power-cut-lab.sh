#!/bin/bash
# A power cut of the whole engine lab (tests/drills/engine-lab.sh; recovery audit, 9 Dec 2026: power-cut.py ran last on 17
# Nov, before the engine): every lab VM, its router too, switched off at once without a shutdown (virsh destroy on the VM
# host), then on again; every machine must run the same parts as before, by itself, and the control page must answer.
# Lab VMs only (kiwi-lab-*), on the VM host of the lab (KIWI_LAB_HOST, default sh3). One PASS or FAIL line per machine.
#
#   tests/drills/power-cut-lab.sh [--pause SECONDS] [--limit MINUTES]
# core1 opens its disk with deb2's Tang server (infra) since 9 Dec; without one it waits for its LUKS password
top=$(cd "$(dirname "$0")/../.." && pwd)
VMHOST=${KIWI_LAB_HOST:-sh3}
pause=10; limit=12
while [ $# -gt 0 ]; do case $1 in --pause) pause=$2; shift 2 ;; --limit) limit=$2; shift 2 ;; *) echo "unknown: $1"; exit 2 ;; esac; done
declare -A ADDR=([gate]=192.168.122.250 [gateb]=192.168.122.251 [ctl]=10.79.0.20 [deb2]=10.79.0.21 [core1]=10.79.0.22 [arm1]=10.79.0.23)
VMS="router gate gateb ctl deb2 core1 arm1 desk1"
on() { timeout 30 bash "$top/tests/drills/engine-lab.sh" on "${ADDR[$1]}" "$2" </dev/null 2>/dev/null; }
parts() { on "$1" 'sudo podman ps --format "{{.Names}}" 2>/dev/null | grep -E "^k[mn]-" | sort | tr "\n" " "'; }
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
bash "$top/tests/drills/engine-lab.sh" kiwi secrets unlock /run/user/1000/kiwi-lab/fleet.yaml --identity /run/user/1000/kiwi-lab/recovery.key </dev/null >/dev/null 2>&1
declare -A BEFORE
for m in "${!ADDR[@]}"; do BEFORE[$m]=$(parts "$m"); say "$m before: ${BEFORE[$m]}"; done
say "power cut: every lab VM off at once"
ssh -o BatchMode=yes "$VMHOST" "for v in $VMS; do virsh -c qemu:///system destroy kiwi-lab-\$v >/dev/null 2>&1 & done; wait; virsh -c qemu:///system list --all | grep kiwi-lab"
sleep "$pause"
say "power back: every lab VM on (the router first, as a house's comes up first)"
ssh -o BatchMode=yes "$VMHOST" "virsh -c qemu:///system start kiwi-lab-router >/dev/null; for v in $VMS; do [ \$v = router ] || virsh -c qemu:///system start kiwi-lab-\$v >/dev/null 2>&1 & done; wait"
t0=$SECONDS
declare -A DONE
while [ $((SECONDS - t0)) -lt $((limit * 60)) ]; do
    left=0
    for m in "${!ADDR[@]}"; do
        [ -n "${DONE[$m]:-}" ] && continue
        now=$(parts "$m")
        if [ -n "$now" ] && [ "$now" = "${BEFORE[$m]}" ]; then DONE[$m]=$((SECONDS - t0)); say "$m back after ${DONE[$m]} s"; else left=$((left + 1)); fi
    done
    [ $left = 0 ] && break
    sleep 15
done
for m in "${!ADDR[@]}"; do
    if [ -n "${DONE[$m]:-}" ]; then echo "PASS $m: every part back (${DONE[$m]} s)"; else echo "FAIL $m: now '$(parts "$m")', before '${BEFORE[$m]}'"; fi
done
st=$(on ctl 'systemctl is-active kn-control'); [ "$st" = active ] && echo "PASS the control node runs" || echo "FAIL the control node: $st"
bash "$top/tests/drills/engine-lab.sh" login 2>&1 | tail -1 | grep -q "logged in" && echo "PASS the control page answers and opens" || echo "FAIL the control page"
