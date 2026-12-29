"""What a whole disk says about its health in the machine's report (facts.PROBE)."""
import json

from . import util

# The agent and an SSH status can ask together. Keep the answer by disk across restarts, including an empty
# answer for a disk that slept or refused. Ask side by side so several slow disks cost one timeout in all.
PROBE = r"""
(
    umask 077
    cache=/var/lib/kiwi-server/disk-health
    timeout -s KILL 2 lsblk -dnro NAME,TYPE,WWN,SERIAL | (
        files=
        while read -r name kind id; do
            [ "$kind" = disk ] || continue
            case "$name" in
                mmcblk[0-9]*boot*|mmcblk*rpmb) continue ;;
                mmcblk[0-9]*)
                    dev=/sys/block/$name/device
                    [ -r "$dev/life_time" ] || [ -r "$dev/pre_eol_info" ] || continue
                    set -- sh -c 'printf "mmc %s|%s" "$(cat "$1/life_time")" "$(cat "$1/pre_eol_info")"' sh "$dev" ;;
                nvme[0-9]*n[0-9]*|sd[a-z]*)
                    # Autodetection can spin up a disk. Stop too if ATA cannot tell its power mode.
                    type=sat
                    case "$name" in nvme*) type=nvme ;; esac
                    if [ "$type" = nvme ] && command -v nvme >/dev/null; then
                        set -- nvme smart-log -o json "/dev/$name"
                    elif command -v smartctl >/dev/null; then
                        set -- smartctl -j -n standby,2,2 -d "$type" -H -A "/dev/$name"
                    else continue
                    fi ;;
                *) continue ;;
            esac
            mkdir -p "$cache" || break
            key=$(printf '%s' "${id:-$name}" | sha256sum) || continue
            file=$cache/${key%% *}
            files="$files $name:$file"
            (
                flock -n 8 || exit
                [ -z "$(find "$file" -mmin -1440)" ] || exit
                touch "$file" || exit
                # smartctl also exits nonzero when the disk has failed. Keep its JSON either way.
                timeout -s KILL 3 "$@" </dev/null > "$file.new"
                mv -f "$file.new" "$file"
            ) 8>>"$file.lock" &
        done
        wait
        for pair in $files; do
            file=${pair#*:}
            [ -s "$file" ] || continue
            kv disk_health "${pair%%:*} $(head -c 32768 "$file" | sed 's/^ *//' | tr -d '\r\n')"
        done
    ) | LC_ALL=C awk '{n += length($0) + 1; if (n <= 131072) print}'   # whole lines only, of the agent's 512 KiB
) 2>/dev/null
"""


def number(value, most=255):
    return value if type(value) is int and 0 <= value <= most else None


# JEDEC gives a range for each of two kinds of flash. 1 means up to 10% used, 10 means 90–100%, 11 past its life.
LIFE_TIME = {"0x%02x" % i: (i - 1) * 10 for i in range(1, 12)}


def emmc(text):
    life, _, before = text.partition("|")
    worn = max((LIFE_TIME[x] for x in life.lower().split() if x in LIFE_TIME), default=None)
    before = before.strip()
    if before == "0x03":
        state, reason = "Replace it", "Urgent wear warning"
    elif before == "0x02":
        state, reason = "Wears out", "Few spare blocks"
    elif worn is None and before != "0x01":
        return None
    else:
        state, reason = "Wears out" if (worn or 0) >= 90 else "OK", ""
    return {"state": state, "reason": reason, "worn": worn, "emmc": True}


# ATA attributes are vendor specific. The normalised life left counts down. The raw wear levelling count
# can be thousands of erase cycles, and the same attribute number can mean something else on another disk.
LIFE_LEFT = ("Wear_Leveling_Count", "Media_Wearout_Indicator", "SSD_Life_Left", "SSD_Life_Remaining",
             "Percent_Lifetime_Remain", "Remaining_Lifetime_Perc", "Percent_Life_Remaining")
LIFE_USED = ("Percent_Rated_Life_Used", "Percent_Lifetime_Used", "Percentage_Used")


def reading(text):
    """The verdict and the numbers behind it, or nothing. A temperature alone says nothing about a disk's health."""
    if text.startswith("mmc "):
        return emmc(text[4:])
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    status = data.get("smart_status")
    passed = status.get("passed") if isinstance(status, dict) else None
    # Bit 3 alone says the drive failed its health check. Other bits can be a command the drive refused.
    tool = data.get("smartctl")
    if isinstance(tool, dict) and (number(tool.get("exit_status")) or 0) & 8:
        passed = False
    # smartctl puts the NVMe log inside its answer. nvme-cli gives the log alone, with shorter names and kelvins.
    log = data.get("nvme_smart_health_information_log", data)
    if not isinstance(log, dict):
        log = {}
    critical = number(log.get("critical_warning"))
    worn = number(log.get("percentage_used", log.get("percent_used")))
    spare = number(log.get("available_spare", log.get("avail_spare")), 100)
    threshold = number(log.get("available_spare_threshold", log.get("spare_thresh")), 100)
    temp = data.get("temperature")
    if isinstance(temp, dict):
        temp = temp.get("current")
    elif log is data and type(temp) is int and temp >= 200:
        temp -= 273
    else:
        temp = log.get("temperature")
    attrs = data.get("ata_smart_attributes")
    table = attrs.get("table") if isinstance(attrs, dict) else None
    sectors = {}
    for a in table if isinstance(table, list) else ():
        if not isinstance(a, dict):
            continue
        raw = a.get("raw")
        count = number(raw.get("value"), 2**48 - 1) if isinstance(raw, dict) else None
        if a.get("id") in (5, 197, 198) and count is not None:
            sectors[a["id"]] = count
        if a.get("name") == "Wear_Leveling_Count" and worn is not None:
            continue                # prefer an explicit lifetime over the normalised erase count
        if a.get("name") in LIFE_LEFT and number(a.get("value"), 100) is not None:
            worn = 100 - a["value"]
        elif a.get("name") in LIFE_USED and count is not None and count <= 255:
            worn = count

    reason = ""
    if sectors.get(197):
        reason = util.count(sectors[197], "pending sector")
    elif sectors.get(198):
        reason = util.count(sectors[198], "uncorrectable sector")
    elif spare is not None and threshold is not None and spare < threshold:
        reason = "Low spare space"
    elif critical:
        reason = "Critical warning"
    elif passed is False:
        reason = "Health check failed"
    if not reason and passed is not True and critical is None and worn is None and not sectors:
        return None
    state = "Replace it" if reason else "Wears out" if (worn or 0) >= 90 else "OK"
    return {"state": state, "reason": reason, "worn": worn, "reallocated": sectors.get(5),
            "temperature": temp if type(temp) is int and -60 <= temp <= 150 else None}
