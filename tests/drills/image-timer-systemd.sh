#!/bin/bash
# kiwi-stack's weekly image update timer is persistent (Persistent=true): systemd counts from its last run with the
# calendar the timer has NOW. Last run three days ago, a maintenance window set to yesterday's weekday: for systemd that
# day was missed, and `kiwi-stack update` starts at once, in the middle of the day (backlog 264, a review of 22 Dec 2026).
# The role's window step sets the timer's stamp to now before the timer reads its new calendar.
#
#   image-timer-systemd.sh [IMAGE]    a container whose first process is systemd, without any network (default: the
#                                     control image); in it the timer as kiwi-stack writes it, with a stand-in for
#                                     `kiwi-stack update` that only says that it ran:
#                                       1. the drop-in written by hand and the timer restarted: the update starts at once
#                                          (what systemd does: the fault);
#                                       2. the same drop-in written by this checkout's window step (roles.window_lines):
#                                          it does not start, and its next run is the next time in the window.
#                                     Ends with 1 when 1 did not start it (nothing proven) or 2 did. Touches no machine.
set -uo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
image=${1:-ghcr.io/derlocke-ng/kiwi-server-control:2}
name=kiwi-drill-image-timer-$$
podman run -d --rm --name "$name" --systemd=always --network none -v "$here":/src:ro,z --entrypoint /usr/lib/systemd/systemd "$image" >/dev/null \
    || { echo "the container did not start"; exit 2; }
trap 'podman rm -f "$name" >/dev/null 2>&1' EXIT
inside() { podman exec -i "$name" "$@"; }
for _ in $(seq 60); do inside systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 0.5; done

inside bash -s <<'IN'
set -uo pipefail
d=/etc/systemd/system; stamp=/var/lib/systemd/timers/stamp-kiwi-stack-update.timer; dropin=$d/kiwi-stack-update.timer.d/10-kiwi-window.conf
day=$(LC_ALL=C date -d yesterday +%a)                   # the window somebody sets: yesterday's weekday, 03:30
printf '[Service]\nType=oneshot\nExecStart=/bin/sh -c "date >> /ran"\n' > $d/kiwi-stack-update.service
printf '[Timer]\nOnCalendar=Sun *-*-* 00:00:00\nPersistent=true\nRandomizedDelaySec=2h\nFixedRandomDelay=true\n[Install]\nWantedBy=timers.target\n' > $d/kiwi-stack-update.timer
ran() { sleep 3; [ -s /ran ]; }
start() {       # the timer as it has been for weeks: its last run three days ago
    systemctl disable -q --now kiwi-stack-update.timer 2>/dev/null; rm -rf /ran "${dropin%/*}"; systemctl daemon-reload
    mkdir -p "${stamp%/*}"; touch -d '3 days ago' "$stamp"
    systemctl enable -q --now kiwi-stack-update.timer
    if ran; then echo "the timer started the update before anything changed: this drill proves nothing"; exit 2; fi
}
next() { systemctl show -p NextElapseUSecRealtime --value kiwi-stack-update.timer; }

start
echo "1. by hand: the drop-in (OnCalendar=$day *-*-* 03:30:00), daemon-reload, try-restart; last run: $(date -r "$stamp" '+%a %F %R')"
mkdir -p "${dropin%/*}"; printf '[Timer]\nOnCalendar=\nOnCalendar=%s *-*-* 03:30:00\nRandomizedDelaySec=0\n' "$day" > "$dropin"
systemctl daemon-reload; systemctl try-restart kiwi-stack-update.timer
if ran; then echo "   the update STARTED AT ONCE ($(cat /ran)): the fault"; one=started; else echo "   it did not start (next run: $(next))"; one=not; fi

start
echo "2. the window step of this checkout writes the same drop-in"
PYTHONPATH=/src/lib DAY=$day python3 - > /step.sh <<'PY'
import os
from kiwiserver import roles, windows
text = "[Timer]\nOnCalendar=\nOnCalendar=%s *-*-* 03:30:00\nRandomizedDelaySec=0min\n" % os.environ["DAY"]
print("\n".join(["set -uo pipefail", "declare -A KS_WINDOW_FILES=() KS_WINDOW_HOW=() KS_WINDOW_APT=()",
                 "KS_WINDOW_ORDER=(%s)" % windows.IMAGES_DROPIN,
                 "KS_WINDOW_HOW[%s]='0644 kiwi-stack-update.timer %s'" % (windows.IMAGES_DROPIN, windows.IMAGES_TIMER),
                 "KS_WINDOW_FILES[%s]=%s" % (windows.IMAGES_DROPIN, roles._ansi_c(text)),
                 "ks_say() { echo \"   $*\"; }"] + roles.window_lines() + ["ks_update_window"]))
PY
bash /step.sh
if ran; then echo "   the update STARTED AT ONCE ($(cat /ran))"; two=started; else echo "   it did not start; its next run: $(next)"; two=not; fi
[ "$one" = started ] || { echo "1 did not start the update here: nothing proven (this systemd counts otherwise?)"; exit 1; }
[ "$two" = not ]
IN
rc=$?
echo "image-timer-systemd: $([ $rc = 0 ] && echo passed || echo "FAILED ($rc)")"
exit $rc
