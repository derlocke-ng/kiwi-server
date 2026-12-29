#!/usr/bin/env bash
# installer for kiwi-server — kiwi-updater convention:
#   ./install.sh install|update|uninstall [--purge]
#
# Everything is user-level (SCOPES=user): no root, nothing outside your home.
#   kiwi-server, kiwi-server-gui  -> $KIWI_PREFIX/bin        (~/.local/bin)
#   python package, roles, container -> $KIWI_PREFIX/lib/kiwi-server
#   desktop entry, icon, completion  -> $XDG_DATA_HOME (~/.local/share)
# The icon is kiwi-icons' kiwi-server (svg/classic plus the PNG renders),
# installed into the hicolor theme under the app id, as the desktop file names it.
# Building ISOs needs butane, coreos-installer and xorriso — installed natively
# or, on an ostree desktop, inside a container: kiwi-server toolchain build.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${KIWI_PREFIX:-$HOME/.local}"
SHARE="${XDG_DATA_HOME:-$HOME/.local/share}"
LIB="$PREFIX/lib/kiwi-server"
APP_ID="eu.kiwinetwork.KiwiServer"
ICON_SIZES=(48 64 128 256 512)
ACTION="${1:-${KIWI_ACTION:-install}}"
PURGE="${KIWI_PURGE:-0}"
[[ "${2:-}" == --purge ]] && PURGE=1

say()  { printf ':: %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }

# kiwi runs the installer once per scope the manifest declares; this app has one
if [[ ${KIWI_SCOPE:-user} != user ]]; then
    say "kiwi-server is user-scope only; nothing to do for scope '${KIWI_SCOPE}'"
    exit 0
fi
[[ $EUID -eq 0 && -z ${KIWI_SCOPE:-} ]] && warn "running as root installs into /root/.local — run it as your own user"

want_gui() {
    [[ ${KIWI_GUI:-} == 0 ]] && return 1
    [[ -n ${KIWI_GUI:-} ]] && return 0
    # the same import the GUI does — typelib paths differ between Fedora and Debian's multiarch
    python3 -c 'import gi; gi.require_version("Gtk", "4.0"); gi.require_version("Adw", "1")' 2>/dev/null
}

do_install() {
    command -v python3 >/dev/null 2>&1 || { echo "error: python3 is required" >&2; exit 1; }
    python3 -c 'import yaml' 2>/dev/null ||
        warn "python3 cannot import yaml — install python3-pyyaml (rpm-ostree install python3-pyyaml, or pip install --user pyyaml)"
    python3 -c 'import jinja2' 2>/dev/null ||
        warn "python3 cannot import jinja2 — module roles need it (pip install --user jinja2, or rpm-ostree install python3-jinja2)"

    say "installing the library to $LIB"
    rm -rf "$LIB"
    mkdir -p "$LIB"
    cp -r "$SRC/lib/kiwiserver" "$SRC/lib/kiwimodules" "$SRC/lib/shamir_mnemonic" "$SRC/roles" "$SRC/modules" "$SRC/providers" "$SRC/container" "$SRC/examples" "$LIB/"
    find "$LIB" -name '__pycache__' -type d -prune -exec rm -rf {} +
    # the example secrets dir holds only a note; the user's own files never come from here
    rm -rf "$LIB/examples/secrets"

    say "installing kiwi-server to $PREFIX/bin"
    install -Dm755 "$SRC/bin/kiwi-server" "$PREFIX/bin/kiwi-server"
    install -Dm644 "$SRC/data/bash-completion/kiwi-server" \
        "$SHARE/bash-completion/completions/kiwi-server"

    if want_gui; then
        say "installing kiwi-server-gui + desktop entry + icon"
        # kiwi decides KIWI_GUI by the GTK4 typelib alone; say so when the rest is missing
        python3 -c 'import gi; gi.require_version("Gtk", "4.0"); gi.require_version("Adw", "1")' 2>/dev/null ||
            warn "the GUI needs python3-gobject, gtk4 and libadwaita (Fedora: python3-gobject libadwaita; Debian: python3-gi gir1.2-gtk-4.0 gir1.2-adw-1) — kiwi-server-gui starts once they are installed"
        # the app uses parts that came with libadwaita 1.6 (button rows, the spinner): on an older one
        # it starts, and a window with one of them stays empty
        adw=$(python3 -c 'import gi; gi.require_version("Adw", "1"); from gi.repository import Adw; print("%d.%d" % (Adw.MAJOR_VERSION, Adw.MINOR_VERSION))' 2>/dev/null || true)
        if [[ -n $adw && $(printf '%s\n' 1.6 "$adw" | sort -V | head -n1) != 1.6 ]]; then
            warn "the app needs libadwaita 1.6 or newer and this system has $adw: some of its windows stay empty"
        fi
        install -Dm755 "$SRC/gui/kiwi-server-gui" "$PREFIX/bin/kiwi-server-gui"
        # Preferences, App icon: kiwi-icons' kiwi_icon.py draws the colourways; the stock icon stays
        # here too, so that "Kiwi Server's own" can be put back over a chosen one
        install -Dm644 "$SRC/gui/kiwi_icon.py" "$LIB/kiwi_icon.py"
        # kiwi-template's kit (the job strip with the filling kiwi): beside it, as the app looks for it
        if [[ -d $SRC/gui/kit ]]; then
            rm -rf "$LIB/kit"; cp -r "$SRC/gui/kit" "$LIB/kit"
            find "$LIB/kit" -name '__pycache__' -type d -prune -exec rm -rf {} +
        fi
        install -Dm644 "$SRC/data/icons/$APP_ID.svg" "$LIB/$APP_ID.svg"
        # (kiwi-desktop of 2.331.0 is Kiwi Agent now, its own app: github.com/derlocke-ng/kiwi-agent)
        rm -f "$PREFIX/bin/kiwi-desktop" "$LIB/kiwi_desktop_core.py" "$SHARE/applications/eu.kiwinetwork.KiwiDesktop.desktop"
        mkdir -p "$SHARE/applications"
        sed "s|^Exec=.*|Exec=$PREFIX/bin/kiwi-server-gui|" "$SRC/data/kiwi-server.desktop" \
            > "$SHARE/applications/$APP_ID.desktop"
        install -Dm644 "$SRC/data/icons/$APP_ID.svg" \
            "$SHARE/icons/hicolor/scalable/apps/$APP_ID.svg"
        for size in "${ICON_SIZES[@]}"; do   # bitmaps for the desktops that want them
            install -Dm644 "$SRC/data/icons/${size}x${size}/$APP_ID.png" \
                "$SHARE/icons/hicolor/${size}x${size}/apps/$APP_ID.png"
        done
        command -v gtk-update-icon-cache >/dev/null 2>&1 &&
            gtk-update-icon-cache -qtf "$SHARE/icons/hicolor" 2>/dev/null || true
        command -v update-desktop-database >/dev/null 2>&1 &&
            update-desktop-database -q "$SHARE/applications" 2>/dev/null || true
    else
        say "no GTK4 stack (or KIWI_GUI=0) — skipping the GUI"
    fi

    # its bytecode, once: the launcher writes none (PYTHONDONTWRITEBYTECODE), and without it every single command
    # compiled the whole library again (0.46 s instead of 0.18 s, 16 Dec 2026). A newer Python ignores it: slower, not wrong
    python3 -m compileall -q "$LIB/kiwiserver" "$LIB/kiwimodules" "$LIB/shamir_mnemonic" >/dev/null 2>&1 || true

    # This installer never needs root. If the computer has no gpgv, bring it in the same image as the ISO tools.
    if ! command -v gpgv >/dev/null 2>&1; then
        local rt
        for rt in podman docker; do
            command -v "$rt" >/dev/null 2>&1 && break
        done
        if ! command -v "$rt" >/dev/null 2>&1; then
            warn "Install gpgv to check Debian and Armbian downloads (gnupg2 on Fedora)."
        elif ! "$rt" run --rm --pull=never localhost/kiwi-server-toolchain gpgv --version >/dev/null 2>&1; then
            "$PREFIX/bin/kiwi-server" toolchain build || warn "Install gpgv or run kiwi-server toolchain build again."
        fi
    fi

    say "done — try: kiwi-server doctor  |  kiwi-server init  |  kiwi-server-gui"
    if ! command -v butane >/dev/null 2>&1 || ! command -v coreos-installer >/dev/null 2>&1 ||
       ! command -v xorriso >/dev/null 2>&1; then
        say "ISO tools (butane, coreos-installer, xorriso) are not all installed natively:"
        say "  kiwi-server toolchain build   puts them in a podman/docker image instead"
    fi
}

do_update() { do_install; }

do_uninstall() {
    say "removing kiwi-server"
    rm -f "$PREFIX/bin/kiwi-desktop" "$SHARE/applications/eu.kiwinetwork.KiwiDesktop.desktop"
    rm -f "$PREFIX/bin/kiwi-server" "$PREFIX/bin/kiwi-server-gui" \
          "$SHARE/bash-completion/completions/kiwi-server" \
          "$SHARE/applications/$APP_ID.desktop" \
          "$SHARE/icons/hicolor/scalable/apps/$APP_ID.svg"
    for size in "${ICON_SIZES[@]}"; do
        rm -f "$SHARE/icons/hicolor/${size}x${size}/apps/$APP_ID.png"
    done
    command -v gtk-update-icon-cache >/dev/null 2>&1 &&
        gtk-update-icon-cache -qtf "$SHARE/icons/hicolor" 2>/dev/null || true
    command -v update-desktop-database >/dev/null 2>&1 &&
        update-desktop-database -q "$SHARE/applications" 2>/dev/null || true
    rm -rf "$LIB"
    if [[ $PURGE == 1 ]]; then
        say "purging the ISO cache ${XDG_CACHE_HOME:-$HOME/.cache}/kiwi-server"
        rm -rf "${XDG_CACHE_HOME:-$HOME/.cache}/kiwi-server"
        local rt
        for rt in podman docker; do   # the image kiwi-server toolchain build made
            command -v "$rt" >/dev/null 2>&1 || continue
            "$rt" image rm -f localhost/kiwi-server-toolchain >/dev/null 2>&1 && say "removed the toolchain image ($rt)"
        done
    else
        say "kept the ISO cache in ${XDG_CACHE_HOME:-$HOME/.cache}/kiwi-server and the toolchain image, if any" \
            "(uninstall --purge removes both)"
    fi
    say "fleet files and output directories are yours — nothing of those was touched"
}

case "$ACTION" in
    install)   do_install ;;
    update)    do_update ;;
    uninstall) do_uninstall ;;
    -h|--help|help) echo "usage: $0 install|update|uninstall [--purge]" ;;
    *) echo "usage: $0 install|update|uninstall [--purge]" >&2; exit 1 ;;
esac
