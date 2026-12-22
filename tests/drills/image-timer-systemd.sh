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
#                                     Then a timer that is NOT persistent, the window's restart as install media write
#                                     it (kiwi-reboot-if-required.timer): it ran a moment ago, and its calendar is set to
#                                     a time between that run and now. systemd counts such a timer from its last run
#                                     (or from when it was started) and keeps that across a stop:
#                                       3. by hand, the unit written, daemon-reload, try-restart: the restart starts at once;
#                                       4. stop, the unit written, daemon-reload, start: at once as well;
#                                       5. disable, the unit written, daemon-reload, enable: it does not start;
#                                       6. written by this checkout's window step: it does not start.
#                                     Ends with 1 when 1 or 3 did not start it (nothing proven), or 2 or 6 did.
#                                     Touches no machine. About three minutes.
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
[ "$two" = not ] || exit 1

# ---- a timer that is not persistent: the restart of the maintenance window ------------------------------------------
unit=kiwi-reboot-if-required
printf '[Service]\nType=oneshot\nExecStart=/bin/sh -c "date +%%%%T >> /restarted"\n' > $d/$unit.service
timer() { printf '[Unit]\nDescription=Kiwi Server: update reboot window\n\n[Timer]\nOnCalendar=%s\nPersistent=false\nAccuracySec=1s\n\n[Install]\nWantedBy=timers.target\n' "$1"; }
runs() { if [ -f /restarted ]; then wc -l < /restarted; else echo 0; fi; }
fresh() {       # the timer as it has run for weeks: its last run a moment ago (every 20 s until then); the new time: 1 s after it
    systemctl disable -q --now $unit.timer 2>/dev/null; rm -f /restarted; timer '*:*:0/20' > $d/$unit.timer; systemctl daemon-reload
    systemctl enable -q --now $unit.timer
    for _ in $(seq 50); do [ "$(runs)" -ge 1 ] && break; sleep 0.5; done
    [ "$(runs)" -ge 1 ] || { echo "the timer did not run once: this drill proves nothing"; exit 2; }
    last=$(systemctl show -p LastTriggerUSec --value $unit.timer)
    new=$(date -d "$last + 1 sec" '+%Y-%m-%d %H:%M:%S'); before=$(runs); sleep 2
}
again() { sleep 3; if [ "$(runs)" -gt "$before" ]; then echo "   the restart STARTED AT ONCE ($(tail -1 /restarted))"; return 0; fi; echo "   it did not start"; return 1; }

fresh; echo "3. not persistent, by hand: the unit with OnCalendar=$new (its last run: $last), daemon-reload, try-restart"
timer "$new" > $d/$unit.timer; systemctl daemon-reload; systemctl try-restart $unit.timer
if again; then three=started; else three=not; fi
fresh; echo "4. the same with stop before and start after"
systemctl stop $unit.timer; timer "$new" > $d/$unit.timer; systemctl daemon-reload; systemctl start $unit.timer
if again; then four=started; else four=not; fi
fresh; echo "5. the same with disable before and enable after"
systemctl disable -q --now $unit.timer; timer "$new" > $d/$unit.timer; systemctl daemon-reload; systemctl enable -q --now $unit.timer
if again; then five=started; else five=not; fi
fresh; echo "6. the window step of this checkout writes the unit"
NEW=$new PYTHONPATH=/src/lib python3 - > /step.sh <<'PY'
import os
from kiwiserver import roles
path = "/etc/systemd/system/kiwi-reboot-if-required.timer"
text = ("[Unit]\nDescription=Kiwi Server: update reboot window\n\n[Timer]\nOnCalendar=%s\nPersistent=false\nAccuracySec=1s\n\n"
        "[Install]\nWantedBy=timers.target\n" % os.environ["NEW"])
print("\n".join(["set -uo pipefail", "declare -A KS_WINDOW_FILES=() KS_WINDOW_HOW=() KS_WINDOW_APT=()", "KS_WINDOW_ORDER=(%s)" % path,
                 "KS_WINDOW_HOW[%s]='0644 kiwi-reboot-if-required.timer -'" % path, "KS_WINDOW_FILES[%s]=%s" % (path, roles._ansi_c(text)),
                 "KS_WINDOW_TIMER=kiwi-reboot-if-required.timer", "KS_WINDOW_ON=1",
                 "ks_say() { echo \"   $*\"; }"] + roles.window_lines() + ["ks_update_window"]))
PY
bash /step.sh
if again; then six=started; else six=not; fi
echo "   the timer after the step: $(systemctl is-enabled $unit.timer), $(systemctl is-active $unit.timer)"
echo "by hand $three, stop and start $four, disable and enable $five, the window step $six"
[ "$three" = started ] || { echo "3 did not start the restart here: nothing proven"; exit 1; }
[ "$six" = not ] && [ "$(systemctl is-enabled $unit.timer)" = enabled ] && [ "$(systemctl is-active $unit.timer)" = active ]
IN
rc=$?
echo "image-timer-systemd: $([ $rc = 0 ] && echo passed || echo "FAILED ($rc)")"
exit $rc
