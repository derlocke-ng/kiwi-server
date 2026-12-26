"""Shell lines for the scripts kiwi-server runs on a machine to put a unit of its own there.

`systemctl daemon-reload` makes systemd read every unit again: a quarter of a second on a small
virtual machine, a second and a half on a Rock Pi. `systemctl enable` and `disable` do the same each
time, changed or not. An apply that changed nothing did it seventeen times (28 Nov 2026), six of
them from these scripts. With the lines below a unit is written only when it differs, systemd reads
its units again only then, and a unit is enabled only when it is not yet. A timer is started anew only
when its unit was written, and any other file is written only when it differs: the unchanged Update
network of 22 Dec 2026 stopped and started every machine's agent timer at every apply.

No percent sign in here: the scripts these lines go into are %-formatted.
"""

PRELUDE = r'''
kiwi_changed=
kiwi_wrote=
kiwi_unit() {       # NAME: what comes on stdin becomes /etc/systemd/system/NAME, unless it is that already (kiwi_wrote: 1 when written)
    mkdir -p "$(dirname "/etc/systemd/system/$1")"
    cat > "/etc/systemd/system/$1.new"
    if [ -f "/etc/systemd/system/$1" ] && [ "$(cat "/etc/systemd/system/$1.new")" = "$(cat "/etc/systemd/system/$1")" ]; then rm -f "/etc/systemd/system/$1.new"; kiwi_wrote=
    else kiwi_sync "/etc/systemd/system/$1.new"; mv "/etc/systemd/system/$1.new" "/etc/systemd/system/$1"; kiwi_changed=1; kiwi_wrote=1; fi
}
# NAME.new on the disk before it takes NAME's place: renamed unwritten, a power cut left NAME empty (XFS, CoreOS's
# root: the lab's power cut, 9 Dec 2026, left a machine agent of 0 bytes that never reported again)
kiwi_sync() { sync "$1" 2>/dev/null || sync; }
kiwi_put() {        # PATH [MODE]: what comes on stdin becomes PATH, on the disk before it takes PATH's place; left when it is that already
    cat > "$1.new" || return 1
    if [ -f "$1" ] && [ "$(cat "$1.new")" = "$(cat "$1")" ]; then rm -f "$1.new"; kiwi_wrote=; return 0; fi
    if [ -n "${2:-}" ]; then chmod "$2" "$1.new" || return 1; fi
    kiwi_sync "$1.new" && mv -f "$1.new" "$1" && kiwi_wrote=1
}
: "${kiwi_wrote-}"      # (read by the scripts that start anew only what was written; one that only writes reads it here)
kiwi_reload() { if [ -n "$kiwi_changed" ]; then systemctl daemon-reload; fi; kiwi_changed=; }
kiwi_timer() {      # UNIT WROTE: it runs; started anew only when its unit was written (WROTE not empty), started when it does not run
    if [ -n "${2:-}" ]; then systemctl restart "$1"; else systemctl is-active -q "$1" 2>/dev/null || systemctl start "$1"; fi
}
kiwi_enable() {     # [--now] UNIT: enabled, and started, when it is not yet
    kiwi_now=; if [ "$1" = --now ]; then kiwi_now=1; shift; fi
    systemctl is-enabled -q "$1" 2>/dev/null || systemctl enable -q "$1"
    if [ -n "$kiwi_now" ]; then systemctl is-active -q "$1" 2>/dev/null || systemctl start "$1"; fi
}
'''


# HMAC-SHA256 in hex of stdin, with the key in FILE (as `openssl dgst -hmac "$(cat FILE)"` gives it: trailing newlines left
# out, 64 bytes at most), in POSIX sh with od, awk and sha256sum. The key is never on a command line, where every process
# of the machine can read it in /proc (the outside review of 25 Dec 2026, 1.1). Nothing written to a disk
HMAC = r'''kiwi_hmac() {
    kiwi_p=$(od -An -v -tx1 "$1" | awk '
        function x(a, b,   r, p) { r = 0; p = 1; while (a > 0 || b > 0) { if (a % 2 != b % 2) r += p; a = int(a / 2); b = int(b / 2); p *= 2 }; return r }
        { for (i = 1; i <= NF; i++) k[n++] = $i }
        END { while (n > 0 && k[n - 1] == "0a") n--
              if (n > 64) exit 1
              for (i = 0; i < 64; i++) { b = i < n ? (index("0123456789abcdef", substr(k[i], 1, 1)) - 1) * 16 + index("0123456789abcdef", substr(k[i], 2, 1)) - 1 : 0
                  ip = ip sprintf("\\%03o", x(b, 54)); op = op sprintf("\\%03o", x(b, 92)) }
              print ip; print op }') || return 1
    kiwi_i=$( { printf "${kiwi_p%%
*}"; cat; } | sha256sum | cut -c1-64 | awk '{ for (i = 1; i <= 64; i += 2) printf "\\%03o", (index("0123456789abcdef", substr($0, i, 1)) - 1) * 16 + index("0123456789abcdef", substr($0, i + 1, 1)) - 1 }')
    { printf "${kiwi_p#*
}"; printf "$kiwi_i"; } | sha256sum | cut -c1-64
}
'''
