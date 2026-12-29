#!/bin/bash
# The app with a made-up network (madeup.py), shown in a browser by GTK's Broadway: to look at
# the app and click it without a real network. Nothing real is asked or changed: `list`,
# `status` and `secrets status` are answered by the stand-in, the rest by this checkout.
#
#   tests/drills/app-preview.sh        then open http://127.0.0.1:8087   (Ctrl+C ends it)
#   tests/drills/app-preview.sh WALK.py   the same network, and WALK.py drives the app instead of a
#                                         person (tests/drills/app-walk.py: tests/test_app_starts.py)
#   KIWI_PREVIEW=fresh …                  a network as the first run leaves it instead: made here by this
#                                         checkout's `init --answers` (a master elsewhere, two machines
#                                         at home, nothing installed), every command the real one. It
#                                         runs without any network at all (bwrap): a real command with
#                                         the name of a machine that exists somewhere must reach nothing.
#                                         Only with a walk: its page cannot be reached from a browser.
# KIWI_BROADWAY: the display's number (7; Broadway's page is at port 8080 + it).
# KIWI_SCREEN: the size of that screen for a walk (1280x860).
# KIWI_DISPLAY=broadway|wayland: which display; a walk takes a Wayland compositor without a screen
# (mutter --headless) when there is one, a person always gets Broadway.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
# only in a private session: a throwaway runtime folder and a bus that starts nothing (the
# owner's rules, 19 Nov 2026; tools/private-session.sh says why)
[ "${KIWI_PRIVATE_SESSION:-}" = 1 ] || exec "$root/tools/private-session.sh" "$0" "$@"
# A walk or pictures (nobody at a browser): all of it, the app too, in a network namespace with nothing
# in it. The app itself looks at the network (is this computer on the VPN? it opens port 443 of the
# network's first services by name), and a preview never looks at a real one. For a person at a
# browser the app has to be reached, so there it is the made-up network's names that lead nowhere
# (madeup.py: the domain .example).
# The fresh network (KIWI_PREVIEW=fresh) runs real commands for everything: only ever as a walk, and never
# with a network, not in CI either.
if [ "${KIWI_PREVIEW:-madeup}" = fresh ] && [ -z "${1:-}" ]; then
    echo "app-preview: KIWI_PREVIEW=fresh wants a walk (tests/drills/app-walk.py, app-shots.py)" >&2; exit 2
fi
# And in a closed box (a security scan, 20 Dec 2026): previewing a checkout runs its code, somebody else's perhaps, and
# that had this computer's whole disk to write to and a home to read. It gets an empty home, an empty /run/user (the
# desktop's bus would start anything for it), no process of this computer and all else read-only; it writes to KIWI_SHOTS.
if [ "${KIWI_BOXED:-}" != 1 ]; then
    base=${PYTHONUSERBASE:-$HOME/.local}
    box=(bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs "$HOME" --tmpfs "/run/user/$(id -u)")
    for p in "$root" "$base/lib" "${KIWI_PREVIEW_ICONS:-}" "${1:-}"; do       # (pip's packages, icons, a walk from elsewhere)
        [ -z "$p" ] || [ ! -e "$p" ] || box+=(--ro-bind "$(readlink -f "$p")" "$(readlink -f "$p")")
    done
    if [ -n "${KIWI_SHOTS:-}" ]; then mkdir -p "$KIWI_SHOTS"; KIWI_SHOTS=$(cd "$KIWI_SHOTS" && pwd); export KIWI_SHOTS; box+=(--bind "$KIWI_SHOTS" "$KIWI_SHOTS"); fi
    box+=(--bind "$XDG_RUNTIME_DIR" "$XDG_RUNTIME_DIR" --chdir "$root" --unshare-pid --unshare-ipc --die-with-parent --new-session)
    [ -z "${1:-}" ] || box+=(--unshare-net)
    if "${box[@]}" -- true 2>/dev/null; then
        [ $# = 0 ] || set -- "$(readlink -f "$1")" "${@:2}"
        exec "${box[@]}" -- env KIWI_BOXED=1 ${1:+KIWI_NONET=1} "$root/tests/drills/app-preview.sh" "$@"
    elif [ "${CI:-}" != true ]; then
        echo "app-preview: bwrap (bubblewrap) cannot make a closed box here, and without one nothing is previewed" >&2; exit 77
    elif [ -n "${1:-}" ]; then          # (a CI container that may make none: nothing of a person is on it)
        if unshare -r -n true 2>/dev/null; then
            exec unshare -r -n env KIWI_BOXED=1 KIWI_NONET=1 "$0" "$@"
        elif [ "${KIWI_PREVIEW:-madeup}" = fresh ]; then
            echo "app-preview: neither bwrap nor unshare can cut the walk off from the network here" >&2; exit 77
        fi
    fi
fi
r=$(mktemp -d "$XDG_RUNTIME_DIR/kiwi-app-preview.XXXXXX")
mkdir -p "$r/rt" "$r/home" "$r/home/kiwi" "$r/bin"
chmod 700 "$r/rt"
base=${PYTHONUSERBASE:-$HOME/.local}          # a throwaway HOME hides what pip put into the real one
fresh=
if [ "${KIWI_PREVIEW:-madeup}" = fresh ]; then
    fresh=1
    cat > "$r/answers.json" <<'ANSWERS'
{"domain": "example", "master_where": "vps", "master_address": "203.0.113.10", "exit": "direct", "master_name": "trifle",
 "lan_subnet": "192.168.1.0/24", "lan_gateway": "192.168.1.1", "admin_key": "generate",
 "nodes": [{"preset": "cloud", "address": "192.168.1.30", "name": "plum"},
           {"preset": "gateway", "address": "192.168.1.31", "name": "cherry"}]}
ANSWERS
    # (what init says is kept out of sight: it shows the new network's recovery key)
    # (the same runtime folder as the app gets below: the open store's RAM folder is looked for there)
    HOME="$r/home" PYTHONUSERBASE="$base" XDG_RUNTIME_DIR="$r/rt" "$root/bin/kiwi-server" init "$r/home/kiwi/fleet.yaml" --answers "$r/answers.json" \
        > "$r/init.log" 2>&1 || { grep -i 'error' "$r/init.log" | head -n 3 >&2; rm -rf "$r"; exit 1; }
else
python3 -c "import sys; sys.path.insert(0, '$here'); import madeup; print(madeup.fleet_yaml(), end='')" > "$r/home/kiwi/fleet.yaml"
# no animations: under Broadway a page's cross-fade can stop half-way and stay so (1 Dec 2026)
# and GNOME's font (a private session has no settings daemon: GTK fell back to its own 10 pt, smaller than on a desktop)
mkdir -p "$r/home/.config/gtk-4.0" && printf '[Settings]\ngtk-enable-animations=false\ngtk-font-name=%s\n' "${KIWI_PREVIEW_FONT:-Adwaita Sans 11}" > "$r/home/.config/gtk-4.0/settings.ini"
# the icon theme of the desktop it runs on (KIWI_PREVIEW_ICONS: a theme's folder, e.g. ~/.local/share/icons/Papirus), read
# where it is: the owner's desktop has Papirus-Dark, and the page draws Papirus's icons too
if [ -n "${KIWI_PREVIEW_ICONS:-}" ] && [ -d "$KIWI_PREVIEW_ICONS" ]; then
    mkdir -p "$r/home/.local/share/icons" && ln -s "$KIWI_PREVIEW_ICONS" "$r/home/.local/share/icons/$(basename "$KIWI_PREVIEW_ICONS")"
    printf 'gtk-icon-theme-name=%s\n' "$(basename "$KIWI_PREVIEW_ICONS")" >> "$r/home/.config/gtk-4.0/settings.ini"
fi
# two devices on its VPN, by name only (Devices lists the files; these are empty)
mkdir -p "$r/home/kiwi/secrets/devices" && : > "$r/home/kiwi/secrets/devices/annas-phone.conf" && : > "$r/home/kiwi/secrets/devices/laptop.conf"
# (the large network: all of its devices, with their VPN addresses)
[ -z "${KIWI_PREVIEW_MANY:-}" ] || python3 -c "import sys; sys.path.insert(0, '$here'); import madeup
for n, text in madeup.devices(): open('$r/home/kiwi/secrets/devices/%s.conf' % n, 'w').write(text)"
fi
if [ -n "$fresh" ]; then    # the fresh network: this checkout's kiwi-server for everything
cat > "$r/bin/kiwi-server" <<STAND
#!/bin/bash
case "\${1:-}" in
    agent) exit 1 ;;     # no resident one
    *) exec "$root/bin/kiwi-server" "\$@" ;;
esac
STAND
else
# What is not made up goes to this checkout's kiwi-server, cut off from every network: a preview never
# looks at a real one. The wizard's questions do (`init --questions` pings each address at home it might
# suggest, eighteen of them), and the made-up machines carry names that real ones have. Until 2 Dec 2026
# these commands ran on the computer's own network, and every walk pinged the local network.
if [ "${KIWI_NONET:-}" = 1 ]; then nonet=""        # (all of this has none already)
elif bwrap --dev-bind / / --unshare-net -- true 2>/dev/null; then nonet="bwrap --dev-bind / / --unshare-net --"     # (this box's own /)
elif unshare -r -n true 2>/dev/null; then nonet="unshare -r -n"
elif [ "${CI:-}" = true ]; then nonet=""    # (a CI container that may make no network namespace: its network is nobody's home)
else echo "app-preview: neither bwrap nor unshare can cut the preview's commands off from the network here" >&2; rm -rf "$r"; exit 77
fi
cat > "$r/bin/kiwi-server" <<STAND
#!/bin/bash
case "\${1:-}" in
    list|status|secrets|onion|history|accounts|access|client|unlock) exec python3 "$here/madeup.py" "\$@" ;;
    control) case "\${2:-}" in activity|orders|add|invite|invites|controllers|me) exec python3 "$here/madeup.py" "\$@" ;; *) exec $nonet "$root/bin/kiwi-server" "\$@" ;; esac ;;
    netboot|power) case " \$* " in *" --porcelain "*) exec python3 "$here/madeup.py" "\$@" ;; *) exec $nonet "$root/bin/kiwi-server" "\$@" ;; esac ;;
    agent) exit 1 ;;     # no resident one: every read goes to the made-up answers above
    *) exec $nonet "$root/bin/kiwi-server" "\$@" ;;
esac
STAND
fi
chmod +x "$r/bin/kiwi-server"
d=${KIWI_BROADWAY:-7}
walk=${1:-}
# The display. For a person: GTK's Broadway, shown in a browser. For a walk: a Wayland compositor
# without a screen (mutter --headless) when there is one, because Broadway's daemon crashes under
# the larger pages (in its decode_nodes, about one run in three: 1 Dec 2026). KIWI_DISPLAY=broadway
# or =wayland says which.
display=${KIWI_DISPLAY:-}
[ -n "$display" ] || { [ -n "$walk" ] && command -v mutter >/dev/null 2>&1 && display=wayland || display=broadway; }
if [ "$display" = wayland ]; then
    XDG_RUNTIME_DIR="$r/rt" mutter --headless --wayland --no-x11 --virtual-monitor "${KIWI_SCREEN:-1280x860}" \
        --wayland-display "kiwi-preview-$d" >"$r/mutter.log" 2>&1 &
    bw=$!
    n=0; while [ ! -S "$r/rt/kiwi-preview-$d" ] && [ $n -lt 50 ]; do sleep 0.2; n=$((n + 1)); done
    if [ -S "$r/rt/kiwi-preview-$d" ]; then
        show="GDK_BACKEND=wayland WAYLAND_DISPLAY=kiwi-preview-$d"
    else                        # (a container without what it needs: Broadway then, as before)
        echo "app-preview: mutter did not start ($(tail -n 1 "$r/mutter.log" | cut -c1-120)): Broadway instead" >&2
        kill $bw 2>/dev/null
        display=broadway
    fi
fi
if [ "$display" != wayland ]; then
    XDG_RUNTIME_DIR="$r/rt" gtk4-broadwayd --address 127.0.0.1 ":$d" >/dev/null 2>&1 &
    bw=$!
    show="GDK_BACKEND=broadway BROADWAY_DISPLAY=:$d"
fi
trap 'kill $bw 2>/dev/null; rm -rf "$r"' EXIT
sleep 1
[ -n "$walk" ] || echo "http://127.0.0.1:$((8080 + d))   (Ctrl+C ends it)"
# the private session's own bus: the app is single-instance, and on the desktop's bus a running
# Kiwi Server would be handed the made-up network instead of this one starting
unset WAYLAND_DISPLAY DISPLAY
if [ -n "$walk" ]; then     # no person: the walk opens the network itself and ends with 0 when nothing broke
    env HOME="$r/home" PYTHONUSERBASE="$base" XDG_RUNTIME_DIR="$r/rt" $show \
        PYTHONDONTWRITEBYTECODE=1 KIWI_SERVER_CLI="$r/bin/kiwi-server" python3 "$walk" "$root" "$r/home/kiwi/fleet.yaml"
    exit $?
fi
HOME="$r/home" PYTHONUSERBASE="$base" XDG_RUNTIME_DIR="$r/rt" GDK_BACKEND=broadway BROADWAY_DISPLAY=":$d" \
    KIWI_SERVER_CLI="$r/bin/kiwi-server" python3 "$root/gui/kiwi-server-gui" "$r/home/kiwi/fleet.yaml"
