"""Local rollback to a previous OSTree deployment, shared with uCore."""

ACTION = "Back to the OS image before"
DOING = "it goes back to the OS image before when an app that ran does not run any more"
LIMIT = " unless you must type the LUKS password"
CONDITION = "only if nobody needs to type the LUKS password"


def row(line):
    return "-", "update-failed", line["do"], int(line.get("after", 15)), int(line.get("tries", 1))


# the units that fetch a new OS image (Fedora CoreOS: Zincati, uCore: rpm-ostree's timer) stand back while the runbook holds
# updates after it went back. Written beforehand: each OS image has its own /etc, and the one gone back to has what was
# there before the update; the mark is in /var, which they share
HOLD = r'''for u in zincati rpm-ostreed-automatic; do
    install -d -m 0755 /etc/systemd/system/$u.service.d
    printf '[Unit]\nConditionPathExists=!/var/lib/kiwi-server/runbook/os.hold\n' > /etc/systemd/system/$u.service.d/95-kiwi-hold.conf
done
'''
NO_HOLD = ("rm -f /etc/systemd/system/zincati.service.d/95-kiwi-hold.conf /etc/systemd/system/rpm-ostreed-automatic.service.d/95-kiwi-hold.conf "
           "/var/lib/kiwi-server/runbook/os.*\n")

# All runbooks carry the same program. Only a configured row invokes this part.
SCRIPT = r'''os_image() {    # booted|rollback: the checksum of that OS image, or nothing
    ostree admin status 2>/dev/null | awk -v w="$1" '
        w == "booted" && $1 == "*" { c = $3 } w == "rollback" && /\(rollback\)/ { c = $1 == "*" ? $3 : $2 }
        END { sub(/\.[0-9]+$/, "", c); print c }'
}
os_up() {       # the containers that run and are not unhealthy, and those that rest by somebody's will
    podman ps --format '{{.Names}} {{.Status}}' 2>/dev/null | awk '$2 == "Up" && !/unhealthy/ { print $1 }'
    find "$held" /run/kiwi-stack/sleeping -maxdepth 1 -type f -printf '%f\n' 2>/dev/null || true
}
os_back_ssh() {  # has the OS image it would go back to, the one after the one that runs, Boot SSH in its boot system?
    local n got past=
    for n in 0 1 2 3 4; do
        got=$(rpm-ostree status --jsonpath "\$.deployments[$n]" 2>/dev/null | tr -d ' \n')
        case $got in '[{'*) ;; *) return 1 ;; esac
        if [ -n "$past" ]; then case $got in *kiwi-boot-*) return 0 ;; *) return 1 ;; esac; fi
        case $got in *'"booted":true'*) past=1 ;; esac
    done
    return 1
}
update_failed() {   # AFTER TRIES: apps that ran before the restart into a new OS image and do not run in it: back to the one before
    local after=$1 tries=$2 cur known='' seen=0 back up gone n i
    if [ -s "$keep/os.hold" ] && [ $((now - $(cat "$keep/os.hold"))) -ge $((7 * 86400)) ]; then
        rm -f "$keep/os.hold"; say "OS updates are taken again"
        systemctl try-restart zincati.service 2>/dev/null; systemctl start --no-block zincati.service 2>/dev/null
    fi
    cur=$(os_image booted); [ -n "$cur" ] || return 0
    read -r known seen 2>/dev/null < "$keep/os.known"        # the image, when it was looked at; then what ran in it, a line each
    if [ -z "$known" ] || [ "$known" = "$cur" ]; then       # the image it knows: what runs in it, every ten minutes
        rm -f "$run/os.told"
        [ -n "$known" ] && [ $((now - seen)) -lt 600 ] && return 0
        { echo "$cur $now"; os_up; } > "$keep/os.known.new" && mv "$keep/os.known.new" "$keep/os.known"
        return 0
    fi
    up=$(cut -d. -f1 "${KIWI_UPTIME:-/proc/uptime}")
    [ "$up" -ge $((after * 60)) ] || return 0
    if command -v flock >/dev/null 2>&1 && ! flock -n "${KIWI_APPLY_LOCK:-/run/kiwi-apply.lock}" true; then return 0; fi     # an apply runs
    # looked at three times: one in a loop of restarts is up for a moment now and then
    for i in 1 2 3; do os_up | sort -u; [ $i = 3 ] || sleep "${KIWI_LOOK:-20}"; done | sort | uniq -c | awk '$1 >= 2 { print $2 }' > "$run/os.up"
    gone=$(tail -n +2 "$keep/os.known" | sort -u | while read -r c; do
        grep -qxF -- "$c" "$run/os.up" && continue
        [ -e "${KIWI_QUADLETS:-/etc/containers/systemd}/$c.container" ] && printf '%s ' "$c"      # (one taken out since is not missing)
    done)
    if [ -z "$gone" ]; then
        { echo "$cur $now"; cat "$run/os.up"; } > "$keep/os.known.new" && mv "$keep/os.known.new" "$keep/os.known"
        say "the new OS image ${cur:0:8} is well: what ran before it runs"
        return 0
    fi
    n=$(grep -c "^$cur " "$keep/os.back" 2>/dev/null || true); back=$(os_image rollback)
    if [ -z "$back" ] || [ "$back" = "$cur" ] || [ "${n:-0}" -ge "$tries" ]; then
        [ -e "$run/os.told" ] || { say "since the OS update to ${cur:0:8} not running: ${gone% }: left to a person"; touch "$run/os.told"; }
        return 0
    fi
    # one more reboot only where its disk opens without a person: with its LUKS password only, everything would be down
    # until someone types it (the lab, 16 December 2026); bound to Tang servers, once enough of them answer
    # (or while the control node says that it sends the password: kiwi-key-only, exit 0)
    if [ -x "${KIWI_KEY_ONLY:-/usr/local/sbin/kiwi-key-only}" ] && ! "${KIWI_KEY_ONLY:-/usr/local/sbin/kiwi-key-only}" >/dev/null; then
        [ -e "$run/os.told" ] || { say "since the OS update to ${cur:0:8} not running: ${gone% }: its disk opens with its LUKS password only, so going back is left to a person"; touch "$run/os.told"; }
        return 0
    fi
    # (bound anew since this start: no start has shown that binding, and without Boot SSH only its screen would be left)
    if [ -e "${KIWI_BOUND_ANEW:-/run/kiwi-server/bound-anew}" ] && ! os_back_ssh; then
        [ -e "$run/os.told" ] || { say "since the OS update to ${cur:0:8} not running: ${gone% }: its disk was bound anew since it started, and the OS image before has no Boot SSH, so going back is left to a person"; touch "$run/os.told"; }
        return 0
    fi
    if [ -x "${KIWI_RINGS_ANSWER:-/usr/local/sbin/kiwi-rings-answer}" ] && ! "${KIWI_RINGS_ANSWER:-/usr/local/sbin/kiwi-rings-answer}"; then return 0; fi
    say "since the OS update to ${cur:0:8} not running: ${gone% }: back to ${back:0:8}, OS updates wait"
    echo "$cur $now" >> "$keep/os.back"; echo "$now" > "$keep/os.hold"; sync
    rpm-ostree cleanup -p >/dev/null 2>&1
    if rpm-ostree rollback >/dev/null 2>&1; then
        mkdir -p /run/kiwi-server 2>/dev/null && echo "back to the OS image before (its runbook)" > /run/kiwi-server/going-down
        systemctl reboot
    else
        rm -f "$keep/os.hold"; say "the OS image before did not come back (rpm-ostree rollback): left to a person"
    fi
}
'''
