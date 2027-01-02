# roles/common/lib.sh — the library every rendered role script carries.
#
# Not a program: kiwi-server pastes this between the generated settings and
# the role's apply.sh. Everything here may rely on the KS_* variables the
# generator defines (KS_HOSTNAME, KS_ADMIN_USER, KS_FILES, KS_ROLE_* ...).
#
# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154

KS_STATE_DIR=/var/lib/kiwi-server
KS_MARKER=$KS_STATE_DIR/role.done
KS_FAILED=$KS_STATE_DIR/role.failed
KS_LOG=/var/log/kiwi-server-role.log
KS_OS=other
KS_APT_UPDATED=0

KS_STEP=starting
ks_say()  { KS_STEP=$*; printf ':: %s\n' "$*"; }
ks_warn() { printf 'warning: %s\n' "$*" >&2; }
ks_die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
ks_asks() { printf 'kiwi-asks: %s\n' "$*" >&2; }        # a question that ends the apply, for a program (docs/reference.md). The sentence for a person follows
# an apply that did all it had to and finds something not up at its end: an exit of its own, so that who asked for an
# update too goes on with it (a newer image may be what that container needs)
KS_NOT_UP=76
ks_not_up() { printf 'error: %s\n' "$*" >&2; ks_images_said; exit "$KS_NOT_UP"; }
ks_fail() { # EXIT LINE COMMAND — the ERR trap: say where it stopped and leave a marker status can show
    local rc=$1 line=$2 cmd=$3 fn=${FUNCNAME[1]:-main}
    # KS_STEP is the last thing ks_say announced, which may be an earlier step; the
    # function the command sits in says where it really stopped
    {
        echo "failed: $(date -u +%FT%TZ)"
        echo "step: $KS_STEP"
        echo "function: $fn"
        echo "command: $cmd (line $line, exit $rc)"
        echo "log: $KS_LOG — last lines:"
        tail -n 20 "$KS_LOG" 2>/dev/null | sed 's/^/  /'
    } > "$KS_FAILED" 2>/dev/null || true
    printf 'error: the role stopped during "%s", in %s: %s (line %s, exit %s) — see %s and %s\n' \
        "$KS_STEP" "$fn" "$cmd" "$line" "$rc" "$KS_LOG" "$KS_FAILED" >&2
    exit "$rc"
}

ks_detect_os() { # debian | ostree | other
    if [[ -f /run/ostree-booted ]]; then echo ostree
    elif [[ -f /etc/debian_version ]]; then echo debian
    else echo other; fi
}
ks_is_debian() { [[ $KS_OS == debian ]]; }
ks_is_ostree() { [[ $KS_OS == ostree ]]; }

# ---- packages (Debian only; an ostree host gets what its image ships) --------
ks_apt_update() {
    ks_is_debian || return 0
    (( KS_APT_UPDATED )) && return 0
    # A fresh Debian fetches its own package lists right after its first boot and holds their
    # lock; apt's lock timeout does not cover that one. Wait for it instead of failing (found:
    # a setup started a minute after the install stopped here).
    local n
    for n in $(seq 90); do
        if apt-get -o DPkg::Lock::Timeout=600 -q update; then
            KS_APT_UPDATED=1
            : > "$KS_STATE_DIR/apt-lists" 2>/dev/null || true       # when: for ks_apt_fresh
            return 0
        fi
        pgrep -x apt-get >/dev/null || pgrep -x apt >/dev/null || pgrep -f unattended-upgrade >/dev/null || break
        (( n == 1 )) && ks_say "the system is fetching its own package lists: waiting for it"
        sleep 10
    done
    ks_die "apt-get update did not work — is the Internet reachable from this machine?"
}
# The package lists, fetched again when this tool last did so a day or more ago (a first apply:
# never). Until 0.9.43 every apply fetched them: 18 of an apply's 43 seconds on a Rock Pi, a few
# on a virtual machine, with nothing to install. What an apply installs asks for the lists itself
# (ks_apt), and the system's own updates fetch theirs.
ks_apt_fresh() {
    ks_is_debian || return 0
    local stamp=$KS_STATE_DIR/apt-lists
    if [[ -e $stamp && -z $(find "$stamp" -mmin +1440 2>/dev/null) ]]; then return 0; fi
    ks_apt_update
}
ks_apt() { # package...
    ks_is_debian || { ks_warn "not Debian — cannot install: $*"; return 0; }
    local p missing=0
    for p in "$@"; do
        dpkg-query -W -f '${Status}' "$p" 2>/dev/null | grep "ok installed" >/dev/null || missing=1
    done
    (( missing )) || return 0       # all there: no lists fetched on every apply (newer ones: the OS's own updates)
    ks_apt_update
    # the lock timeout matters: unattended-upgrades may be running on first boot
    apt-get -o DPkg::Lock::Timeout=600 -q -y --no-install-recommends install "$@"
}

# ---- files ----------------------------------------------------------------------
ks_parent_dir() { # PATH   — the parent exists afterwards; an existing one keeps its mode
    local d
    d=$(dirname "$1")
    [[ -d $d ]] || install -d -m 0755 "$d"
}
# Files reach the machine either embedded in the role script (KS_FILES, base64)
# or as a bundle directory (KS_BUNDLE_DIR: what `kiwi-modules render` writes and
# `kiwi-stack apply DIR` reads) — the same keys name the same files.
declare -p KS_FILES >/dev/null 2>&1 || declare -gA KS_FILES=()
ks_bundle_path() { # KEY -> path inside $KS_BUNDLE_DIR
    local key=$1
    case $key in
        stack/*)        echo "$KS_BUNDLE_DIR/${key#stack/}" ;;
        unit/*)         echo "$KS_BUNDLE_DIR/host-units/${key#unit/}" ;;
        quadlet/*)      echo "$KS_BUNDLE_DIR/quadlets/${key#quadlet/}" ;;
        ca_cert)        echo "$KS_BUNDLE_DIR/kiwi/ca/kiwiCA.crt" ;;
        kiwi-stack)     echo "${KS_STACK_SELF:-/usr/local/bin/kiwi-stack}" ;;
        kiwi-stack-lib) echo "${KS_STACK_LIB_SELF:-/usr/local/lib/kiwi-stack/lib.sh}" ;;
        *)              echo "$KS_BUNDLE_DIR/$key" ;;
    esac
}
ks_has_file() { # KEY
    [[ -n ${KS_FILES[$1]+there} ]] && return 0
    [[ -n ${KS_BUNDLE_DIR:-} && -f $(ks_bundle_path "$1") ]]
}
ks_sync() { # PATH [-f: its whole filesystem]
    # Some filesystems reject fsync. Only a reported write failure should stop an apply.
    local error
    error=$(LC_ALL=C sync "${@:2}" -- "$1" 2>&1) && return 0
    case $error in
        *"No space left"*|*"Input/output error"*|*"I/O error"*|*"Disk quota exceeded"*|*"write error"*|*ENOSPC*|*EIO*)
            echo "$error" >&2; return 1 ;;
    esac
}
ks_replace() { # TMP DEST   — TMP takes DEST's place, on the disk first: a power cut in the middle of
    # an apply leaves the old file or the new one, never an empty one (XFS keeps no data back for a rename)
    ks_sync "$1" && mv -f -- "$1" "$2" && ks_sync "$(dirname -- "$2")"
}

ks_beside() { # DEST   — the name of the file that becomes DEST: beside it, and hidden
    # Programs watch the folders files are put into. Pi-hole's dnsmasq read the names from DEST.tmp and, when that went
    # again, forgot every name it had from there: a machine added minutes ago was "no such name" from the next apply on,
    # until Pi-hole restarted (the first-use walk, 15 Dec 2026). It skips names with a dot in front, as systemd does
    echo "$(dirname -- "$1")/.$(basename -- "$1").kiwi-new"
}

KS_WROTE=0
ks_in_place() { # TMP DEST MODE OWNER   — TMP's content into DEST, which keeps its inode. The whole file lies beside it
    # as DEST.whole while DEST is written: after a power cut in the middle, kiwi-stack's proxy_whole puts it there at the start
    chmod "$3" "$1" "$2" && chown "$4" "$1" "$2" || return 1      # (first: a private key is never readable by others, not even for a moment)
    ks_replace "$1" "$2.whole" || return 1
    cat -- "$2.whole" > "$2" || return 1
    ks_sync "$2" || return 1
    rm -f -- "$2.whole"
}
ks_put() { # TMP DEST MODE OWNER   — TMP becomes DEST; KS_WROTE: 1 when DEST was not there like this already
    local tmp=$1 dest=$2 mode=$3 owner=$4 o=${4%%:*} g=${4##*:}
    # as it is already (content, mode, owner): left alone. An apply that changes nothing writes
    # nothing, and a file a container has mounted keeps its inode
    if [[ -f $dest && ! -L $dest ]] && cmp -s -- "$tmp" "$dest" \
            && [[ $(stat -c '%a %U:%G' -- "$dest" 2>/dev/null) == "$(printf '%o' "$((8#$mode))") $o:$g" ]]; then
        if ks_proxy_file "$dest"; then rm -f -- "$dest.whole"; fi      # (of a write that was cut off: older than this)
        rm -f -- "$tmp"; KS_WROTE=0; return 0
    fi
    if [[ -f $dest && ! -L $dest ]] && ks_proxy_file "$dest"; then
        if ks_proxy_conf "$dest"; then ks_conf_keep "$dest"; fi
        # in place: the running proxy mounts this very file, and a bind mount keeps the inode it had
        # (a rename would leave it the old certificate until its restart)
        ks_in_place "$tmp" "$dest" "$mode" "$owner" || return 1
        KS_WROTE=1; return 0
    fi
    chmod "$mode" "$tmp" && chown "$owner" "$tmp" || return 1
    ks_replace "$tmp" "$dest" || return 1
    KS_WROTE=1
    case $dest in       # a unit, a drop-in or a quadlet: systemd has to read its units again (ks_reload)
        "${KS_SYSTEMD_DIR:-/etc/systemd/system}"/*|/etc/systemd/system/*|/etc/containers/systemd/*) KS_RELOAD_DUE=1 ;;
        */*-pihole/names/*|*/*-pihole/moving/*) ks_names_reread "$dest" ;;     # (a names file of a Pi-hole: its others)
    esac
}

ks_file() { # KEY DEST [MODE] [OWNER]   — write a file the generator provided
    local key=$1 dest=$2 mode=${3:-0600} owner=${4:-root:root} src tmp
    ks_parent_dir "$dest"
    tmp=$(ks_beside "$dest")
    if [[ -n ${KS_FILES[$key]+there} ]]; then
        # (an empty file is a file: a backup server without clients yet has an empty htpasswd, and its role stopped here)
        printf '%s' "${KS_FILES[$key]}" | (umask 077; base64 -d > "$tmp")         # (its own mode comes with ks_put)
    elif [[ -n ${KS_BUNDLE_DIR:-} ]] && src=$(ks_bundle_path "$key") && [[ -f $src ]]; then
        [[ $src -ef $dest ]] && { rm -f "$tmp" 2>/dev/null; return 0; }   # installing itself over itself
        (umask 077; cp "$src" "$tmp")
    else
        ks_die "no file for '$key' — neither embedded nor in ${KS_BUNDLE_DIR:-a bundle directory}"
    fi
    ks_put "$tmp" "$dest" "$mode" "$owner"
}

ks_write() { # DEST [MODE] [OWNER]   — content on stdin
    local dest=$1 mode=${2:-0644} owner=${3:-root:root} tmp
    ks_parent_dir "$dest"
    tmp=$(ks_beside "$dest")
    (umask 077; cat > "$tmp") || return 1
    ks_put "$tmp" "$dest" "$mode" "$owner"
}

ks_subst() { # SRC DEST VAR...   — ${VAR} and $VAR from the current shell, nothing else
    # A stand-in for envsubst (gettext), which an ostree host may not have.
    local src=$1 dest=$2 expr='' v val
    shift 2
    for v in "$@"; do
        val=${!v:-}
        val=${val//\\/\\\\}; val=${val//|/\\|}; val=${val//&/\\&}
        expr+="s|\\\${$v}|${val}|g;s|\\\$$v\\b|${val}|g;"
    done
    val=$(ks_beside "$dest")
    sed -e "$expr" "$src" > "$val" && ks_replace "$val" "$dest"
}

# ---- users -------------------------------------------------------------------------
ks_ensure_user() { # NAME [UID]
    local u=$1 uid=${2:-}
    id "$u" &>/dev/null && return 0
    ks_say "creating user $u"
    if [[ -n $uid ]] && ! getent passwd "$uid" >/dev/null; then
        useradd -m -u "$uid" -s /bin/bash "$u"
    else
        useradd -m -s /bin/bash "$u"
    fi
}
ks_add_to_group() { # USER GROUP
    getent group "$2" >/dev/null || return 0
    # Fedora CoreOS keeps the docker group in /usr/lib/group; getent sees it
    # (nss altfiles) but usermod only reads /etc/group — copy the line over.
    if ! grep -q "^$2:" /etc/group && grep -q "^$2:" /usr/lib/group 2>/dev/null; then
        grep "^$2:" /usr/lib/group >> /etc/group
    fi
    id -nG "$1" | tr ' ' '\n' | grep -x "$2" >/dev/null && return 0
    usermod -aG "$2" "$1"
}

# ---- docker --------------------------------------------------------------------------
ks_ensure_docker() { # [ce|distro]
    local source=${1:-ce}
    if ! command -v docker >/dev/null 2>&1; then
        case $KS_OS in
            debian)
                if [[ $source == distro ]]; then
                    ks_apt docker.io docker-compose-v2 || ks_apt docker.io
                else
                    ks_docker_ce
                fi ;;
            ostree) ks_die "this image has no docker — use a uCore image (ucore-minimal and up ship docker)" ;;
            *)      ks_die "docker is not installed and this is not Debian — install it first" ;;
        esac
    fi
    if [[ ${KS_CHANGE:-} == podman && $KS_DOCKER_WAS != *active:docker.service* ]]; then
        # (enabled where stack.env is written: after a power cut before that its firewall policy would hide the ports of the stack
        # on Podman. A package that was just installed enables them itself)
        systemctl disable docker.socket docker.service 2>/dev/null || true
        systemctl start docker.socket 2>/dev/null || true
        systemctl start docker.service
    else
        # uCore ships docker but leaves the socket disabled
        systemctl enable --now docker.socket 2>/dev/null || true
        systemctl enable --now docker.service
    fi
    docker compose version >/dev/null 2>&1 || ks_compose_plugin
}
ks_ensure_podman() {
    if ! command -v podman >/dev/null 2>&1; then
        case $KS_OS in
            debian) ks_apt podman netavark aardvark-dns catatonit nftables curl ;;
            ostree) ks_die "this image has no podman — every Fedora CoreOS and uCore image ships it; is this one stripped?" ;;
            *)      ks_die "podman is not installed and this is not Debian — install it first" ;;
        esac
    fi
    # the modules' `init: true` needs catatonit (a Recommends on Debian, not a Depends)
    if [[ $KS_OS == debian ]] && ! ls /usr/libexec/podman/catatonit /usr/bin/catatonit >/dev/null 2>&1; then
        ks_apt catatonit
    fi
    # the containers' DNS (a Recommends on Debian, not a Depends): a machine that had podman from before may lack it, and
    # without it no container finds a name: a fresh Pi-hole loads no list and restarts for ever (two boards, 27 Dec 2026)
    if ! ks_container_dns; then
        if [[ $KS_OS == debian ]]; then (ks_apt aardvark-dns) || true; fi
        ks_container_dns || ks_warn "containers have no DNS on this machine: podman's aardvark-dns is missing. Install the package aardvark-dns, then apply again"
    fi
    # netavark sets up the networks with nft; a minimal Debian (a cloud image, Armbian minimal) lacks it
    if [[ $KS_OS == debian ]] && ! command -v nft >/dev/null 2>&1; then
        ks_apt nftables
    fi
    # the modules' host scripts (the gateway's routing, the VPN client's rules) speak iptables;
    # Armbian's image has nft only, and the gateway then routed nothing ("iptables: command not found")
    if [[ $KS_OS == debian ]] && ! command -v iptables >/dev/null 2>&1; then
        ks_apt iptables
    fi
    local pv
    pv=$(podman --version 2>/dev/null | awk '{print $NF}')
    if [[ -n $pv ]] && [[ $(printf '%s\n4.4\n' "$pv" | sort -V | head -1) != 4.4 ]]; then
        ks_die "podman $pv is too old for quadlets (4.4 or newer) — Debian trixie, or runtime: docker in the role block"
    fi
    ks_podman_storage
    # the API socket: what Portainer (and anything else that speaks docker) talks to
    ks_enable --now podman.socket 2>/dev/null || true
    install -d -m 0755 /etc/containers/systemd
}
KS_PODMAN_HELPERS=(/usr/local/libexec/podman /usr/local/lib/podman /usr/libexec/podman /usr/lib/podman)      # (where podman looks)
ks_container_dns() {
    local d
    for d in "${KS_PODMAN_HELPERS[@]}"; do [[ ! -x $d/aardvark-dns ]] || return 0; done
    return 1
}
# Can podman write where its settings put the images? A machine that had podman from before may have a storage.conf of its
# own that points at a disk no longer there. Every pull then failed three times, and the apply blamed the registry (two
# boards, 27 Dec 2026). Said once, before the first pull, with the file and the place. The apply ends here only when podman
# itself names that place and does nothing else either (`podman ps`, three times): all else is said, and the apply goes on
KS_CONTAINERS_DIR=${KS_CONTAINERS_DIR:-/etc/containers}
ks_toml_text() { # KEY FILE: "=VALUE" of the last line that sets it to a text, "=" for an empty one; nothing when none does
    sed -n -e "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\"\\([^\"]*\\)\".*/=\\1/p" \
        -e "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*'\\([^']*\\)'.*/=\\1/p" "$2" | tail -n 1
}
ks_names_place() { # TEXT PLACE: does TEXT name PLACE, something in it, or a folder above it (that one itself, not another in it)?
    local said=" $1 " up=$2 no='[!A-Za-z0-9._/-]'
    [[ $up == /?* ]] || return 1
    # shellcheck disable=SC2053      # (a pattern on purpose)
    [[ $said != *$no"$up"/* ]] || return 0
    while [[ $up == /?* ]]; do
        # shellcheck disable=SC2053
        [[ $said != *$no"$up"$no* ]] || return 0
        up=${up%/*}
    done
    return 1
}
ks_podman_storage() {
    local said at='' f n v tmp='' file=$KS_CONTAINERS_DIR/storage.conf
    if ! said=$(podman info 2>&1 >/dev/null); then
        said=$(awk '/^Error: / { e = $0 } NF { l = $0 } END { print (e != "" ? e : l) }' <<<"$said"); said=${said#Error: }
        if [[ -f $file ]]; then at=$(ks_toml_text graphroot "$file"); at=${at#=}; fi
        if ks_names_place "$said" "$at"; then
            for n in 1 2 3; do
                if podman ps -q >/dev/null 2>&1; then n=0; break; fi
                sleep 2
            done
            (( ! n )) || ks_die "podman cannot use its container storage: $file puts it at $at ($said). Correct graphroot in that file or move the file away, then apply again"
        fi
        ks_warn "podman info does not work on this machine: ${said:-it does not say why}"
    fi
    # where a pull unpacks: the last file that says it counts, as podman reads them; an empty one is podman's own place
    for f in "$KS_CONTAINERS_DIR/containers.conf" "$KS_CONTAINERS_DIR"/containers.conf.d/*.conf; do
        [[ -f $f ]] || continue
        v=$(ks_toml_text image_copy_tmp_dir "$f")
        if [[ -n $v ]]; then tmp=${v#=} file=$f; fi
    done
    [[ $tmp == /* ]] || return 0                # (not set, or "storage": beside the images)
    # (said only: an apply that pulls nothing needs it not. With a limit: a network disk that is away answers never)
    timeout -k 1 "${KS_TMP_LOOK:-10}" sh -c 'f=$(mktemp -p "$1") && rm -f "$f"' sh "$tmp" >/dev/null 2>&1 \
        || ks_warn "podman cannot unpack new images: $file puts them at $tmp (image_copy_tmp_dir), which cannot be written. Correct it in that file or move the file away, then apply again"
}
# What the stack's apps need of the system itself. The mesh app is the kernel's WireGuard: without `wg` it has no direct
# connections and moves to no standby master. Debian brings the kernel's half only; every CoreOS and uCore image has both
ks_app_tools() {
    [[ " ${KS_STACK_MODULES[*]} " == *" mesh "* ]] && ks_is_debian || return 0
    command -v wg >/dev/null 2>&1 || (ks_apt wireguard-tools) \
        || ks_warn "wireguard-tools could not be installed: the VPN goes through the masters, with no direct connections, until the next apply"
    command -v nft >/dev/null 2>&1 || (ks_apt nftables) \
        || ks_warn "nftables could not be installed: no direct connections on the VPN until the next apply"
}
# Docker turns iptables' FORWARD policy to DROP when it starts, and what podman publishes goes
# through that chain too. Left over from a time this machine had runtime: docker, it cuts every
# published port off from the network at the next boot, with the containers all looking fine.
ks_retire_docker() {
    systemctl -q is-active docker.service 2>/dev/null || systemctl -q is-enabled docker.service 2>/dev/null || return 0
    if systemctl -q is-active docker.service && [[ -n $(docker ps -q 2>/dev/null) ]]; then
        ks_warn "docker runs containers here beside the podman stack: its FORWARD policy keeps the stack's published ports from the network"
        return 0
    fi
    ks_say "docker runs nothing here: switching it off, its firewall policy would hide the published ports"
    systemctl disable --now docker.socket docker.service 2>/dev/null || true
    # Restore the owner's forwarding policy after Docker's DROP.
    local status='Status: inactive'
    if command -v ufw >/dev/null; then status=$(LC_ALL=C ufw status 2>/dev/null) || return 0; fi
    case ${status%%$'\n'*} in
        'Status: active') ufw reload || ks_warn "ufw could not restore its forwarding policy" ;;
        'Status: inactive') iptables -P FORWARD ACCEPT 2>/dev/null || true ;;
    esac
}
ks_docker_ce() {
    ks_say "installing Docker CE from download.docker.com"
    ks_apt ca-certificates curl gnupg
    install -m 0755 -d /etc/apt/keyrings
    local codename distro
    distro=$(. /etc/os-release && { [[ $ID == ubuntu || ${ID_LIKE:-} == *ubuntu* ]] && echo ubuntu || echo debian; })  # Armbian comes as either
    curl -fsSL "https://download.docker.com/linux/$distro/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    codename=$(. /etc/os-release && echo "$VERSION_CODENAME")
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$distro $codename stable" \
        > /etc/apt/sources.list.d/docker.list
    KS_APT_UPDATED=0
    ks_apt docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}
ks_compose_plugin() {
    local arch dir=/usr/local/lib/docker/cli-plugins
    arch=$(uname -m)
    ks_say "installing the docker compose plugin into $dir"
    install -d -m 0755 "$dir"
    curl -fsSL "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-$arch" \
        -o "$dir/docker-compose.tmp"
    chmod 0755 "$dir/docker-compose.tmp"
    ks_replace "$dir/docker-compose.tmp" "$dir/docker-compose"
    docker compose version >/dev/null
}

# ---- git -------------------------------------------------------------------------------
ks_git_clone() { # URL REF DIR   — clone, or bring an existing clone to REF
    local url=$1 ref=$2 dir=$3
    if ! command -v git >/dev/null 2>&1; then
        ks_is_debian && ks_apt git
    fi
    if command -v git >/dev/null 2>&1; then
        if [[ -d $dir/.git ]]; then
            git -C "$dir" fetch -q origin
            git -C "$dir" checkout -q "$ref"
            git -C "$dir" pull -q --ff-only origin "$ref" 2>/dev/null || true
        else
            git clone -q --branch "$ref" -- "$url" "$dir"
        fi
        return 0
    fi
    # no git (plain Fedora CoreOS): a GitHub tarball is as good as a clone here
    case $url in
        https://github.com/*)
            local base=${url%.git} tmp
            tmp=$(mktemp -d)
            ks_say "no git — fetching ${base}/archive/${ref}.tar.gz"
            curl -fsSL "${base}/archive/${ref}.tar.gz" | tar -xz -C "$tmp"
            install -d "$dir"
            cp -a "$tmp"/*/. "$dir/"
            rm -rf "$tmp" ;;
        *) ks_die "git is not installed and $url is not on GitHub" ;;
    esac
}

# ---- services / firewall --------------------------------------------------------------
# systemd reads all its units again (daemon-reload): a quarter of a second on a small virtual
# machine, a second and a half on a Rock Pi. `systemctl enable` and `disable` do it every time,
# changed or not. An apply that changed nothing did it seventeen times (28 Nov 2026); now only
# when a unit was written or removed, and a unit is enabled only when it is not yet.
KS_RELOAD_DUE=0
ks_reload() { # [all]   — when a unit or quadlet was written or removed since the last time. `all`: or when
    # anything under the units' folders is newer than this tool's last reload (someone else wrote a
    # unit; or the machine started since: the mark lies under /run). To ask systemd itself which
    # unit wants a reload takes longer than the reload
    local mark=${KS_RELOAD_MARK:-/run/kiwi-stack/units-read}
    if (( ! KS_RELOAD_DUE )) && [[ ${1:-} == all ]]; then
        # (files only: this tool's own writes pass through a temporary file beside the unit, and
        # that alone makes the folder itself newer)
        if [[ ! -e $mark ]] || [[ -n $(find "${KS_SYSTEMD_DIR:-/etc/systemd/system}" /etc/containers/systemd \
                                        \( -type f -o -type l \) -newer "$mark" -print -quit 2>/dev/null) ]]; then
            KS_RELOAD_DUE=1
        fi
    fi
    (( KS_RELOAD_DUE )) || return 0
    systemctl daemon-reload || return 1
    KS_RELOAD_DUE=0
    mkdir -p "${mark%/*}" 2>/dev/null && : > "$mark" || true
}
ks_enable() { # [--now] UNIT...   — enabled, and with --now started, when it is not yet
    local now=0 u rc=0
    if [[ ${1:-} == --now ]]; then now=1; shift; fi
    for u in "$@"; do
        systemctl is-enabled -q "$u" 2>/dev/null || systemctl enable -q "$u" || rc=1
        if (( now )); then systemctl is-active -q "$u" 2>/dev/null || systemctl start "$u" || rc=1; fi
    done
    return $rc
}
ks_disable() { # [--now] UNIT...   — disabled (and stopped) when it is enabled or runs; one that is not there costs nothing
    local now=() u
    if [[ ${1:-} == --now ]]; then now=(--now); shift; fi
    for u in "$@"; do
        if systemctl is-enabled -q "$u" 2>/dev/null || systemctl is-active -q "$u" 2>/dev/null; then
            systemctl disable -q "${now[@]}" "$u" 2>/dev/null || true
        fi
    done
}
ks_unit() { # NAME   — unit file on stdin; systemd reads its units again when this one changed
    ks_write "${KS_SYSTEMD_DIR:-/etc/systemd/system}/$1" 0644
    ks_reload
}
# A calendar timer on stdin, as ks_unit. One that runs and gets another time fires AT ONCE when that time lies between
# its last run and now: systemd counts from the last run it has in memory, with the calendar the timer has now, as soon
# as it reads its units again. A weekly update set to another day started in the middle of the day (within its random
# two hours), a daily VPN restart set to an hour that had passed restarted the VPN client at once (kiwi-server's pull
# request 998 found it with its own timer; tests/timer-systemd.sh shows both with systemd itself). So a timer that runs
# is stopped before systemd reads the other unit, and started again so that it counts from now:
#   - a persistent one (the weekly update) reads its last run from its stamp at its start: the stamp is set to now. Also
#     when it does not run, or its unit is new: turned off and on again, the stamp of its last run is still on the disk.
#     Set before the unit is written: an apply that is cut in between leaves the old text, and the next one does it again;
#   - any other (the daily VPN restart) counts from the moment it was started before, which systemd keeps for as long as
#     it holds the unit, also across a stop: it is disabled too, so that systemd lets go of the unit when it reads its
#     units again, and enabled anew.
KS_TIMER_STAMPS=${KS_TIMER_STAMPS:-/var/lib/systemd/timers}
ks_timer() { # NAME.timer
    local unit=$1 dest=${KS_SYSTEMD_DIR:-/etc/systemd/system}/$1 stamp=$KS_TIMER_STAMPS/stamp-$1 text ran=0 kept=0
    text=$(cat)
    if [[ ! -f $dest || $(< "$dest") != "$text" ]]; then
        if grep -qix 'Persistent=\(true\|yes\|1\|on\)' <<<"$text"; then kept=1; fi
        if [[ -f $dest ]] && systemctl is-active -q "$unit" 2>/dev/null; then
            ran=1
            if (( kept )); then systemctl stop "$unit" 2>/dev/null || true
            else systemctl disable -q --now "$unit" 2>/dev/null || true; fi
            KS_RELOAD_DUE=1
        fi
        if (( kept )) && [[ -e $stamp ]]; then touch "$stamp" 2>/dev/null || true; fi
    fi
    ks_unit "$unit" <<<"$text"
    (( ran )) || return 0
    if (( kept )); then systemctl start "$unit" || true
    else systemctl enable -q --now "$unit" || true; fi
}
# What firewalld holds, asked over D-Bus: busctl answers in a hundredth of a second, firewall-cmd
# starts Python each time (0.7 s on a small machine, and an apply asked seven times: 28 Nov 2026).
# firewall-cmd when busctl is not there or does not answer. Changes still go through firewall-cmd.
ks_fw_bus() { busctl call org.fedoraproject.FirewallD1 "$@" 2>/dev/null || true; }    # no answer: nothing (never a failure: pipefail and the role's error trap)
ks_fw_words() { # busctl's answer on stdin -> its strings, one per line ("…" taken off)
    { grep -o '"[^"]*"' || true; } | tr -d '"'
}
ks_fw_default_zone() {
    local z
    z=$(ks_fw_bus /org/fedoraproject/FirewallD1 org.fedoraproject.FirewallD1 getDefaultZone | ks_fw_words)
    [[ -n $z ]] || z=$(firewall-cmd --get-default-zone 2>/dev/null || true)
    echo "$z"
}
ks_fw_list() { # sources|ports ZONE runtime|permanent   — one per line: 10.9.0.0/16, 80/tcp
    local what=$1 zone=$2 where=$3 fn=getSources path out='' w odd=''
    [[ $what == ports ]] && fn=getPorts
    if command -v busctl >/dev/null 2>&1; then
        if [[ $where == runtime ]]; then
            out=$(ks_fw_bus /org/fedoraproject/FirewallD1 org.fedoraproject.FirewallD1.zone "$fn" s "$zone" || true)
        else
            path=$(ks_fw_bus /org/fedoraproject/FirewallD1/config org.fedoraproject.FirewallD1.config getZoneByName s "$zone" \
                   | { grep -o '/org/[^"]*' || true; })
            [[ -z $path ]] || out=$(ks_fw_bus "$path" org.fedoraproject.FirewallD1.config.zone "$fn" || true)
        fi
    fi
    if [[ -n $out ]]; then
        # as 2 "10.9.0.0/16" "172.128.0.0/24"  ·  aas 2 2 "80" "tcp" 2 "443" "tcp"  ·  a(ss) 2 "80" "tcp" "443" "tcp"
        while read -r w; do
            [[ -n $w ]] || continue
            if [[ $what == ports ]]; then
                if [[ -z $odd ]]; then odd=$w; else echo "$odd/$w"; odd=''; fi
            else
                echo "$w"
            fi
        done < <(ks_fw_words <<<"$out")
        return 0
    fi
    local perm=(); [[ $where == permanent ]] && perm=(--permanent)
    { firewall-cmd "${perm[@]}" --zone="$zone" --list-"$what" 2>/dev/null || true; } | tr ' ' '\n' | { grep . || true; }
}
ks_firewall_ports() { # ufw|firewalld PORT...: numbers, one per line
    local LC_ALL=C firewall=$1 entry p service first last proto sep=-; shift
    [[ $firewall != ufw ]] || sep=:
    for entry in "$@"; do
        p=$entry
        if [[ $p =~ ^[[:alpha:]][[:alnum:]_+.-]*(/(tcp|udp))?$ ]] && service=$(LC_ALL=C getent services "$p" 2>/dev/null); then
            read -r _ service _ <<<"$service"
            # A name for both protocols (domain, for example) is a bare number in ufw.
            if [[ $p != */* ]] && LC_ALL=C getent services "$p/tcp" "$p/udp" >/dev/null 2>&1; then service=${service%/*}; fi
            p=$service
        fi
        if [[ $p =~ ^([0-9]{1,5})([-:]([0-9]{1,5}))?(/(tcp|udp))?$ ]]; then
            first=$((10#${BASH_REMATCH[1]})) last=$((10#${BASH_REMATCH[3]:-0})) proto=${BASH_REMATCH[4]}
            if (( first && first <= 65535 )) && [[ -z ${BASH_REMATCH[2]} || ( last -gt first && last -le 65535 ) ]]; then
                p=$first
                if (( last )); then p+="$sep$last"; fi
                # firewalld always needs a protocol, ufw only for a range.
                if [[ -z $proto && ( $firewall == firewalld || $last != 0 ) ]]; then
                    printf '%s\n' "$p/tcp" "$p/udp"
                else
                    echo "$p$proto"
                fi
                continue
            fi
        fi
        ks_warn "KS_STACK_PORTS: leaving out unknown or invalid port '$entry'"
    done
}
ks_ufw_ports() {
    local file=$KS_STATE_DIR/ufw-id tag ports=() quadlets=() dns=53
    mapfile -t ports < <(ks_firewall_ports ufw "$@")
    if [[ ${KS_STACK_RUNTIME:-} == podman ]]; then
        quadlets=("${KS_STACK_QUADLETS[@]}")
        # ks_stack_host_prep moves aardvark when the stack publishes DNS. The redirect happens before INPUT.
        [[ ! -f $KS_CONTAINERS_DIR/containers.conf.d/50-kiwi-dns.conf ]] || dns=5533
    fi
    if [[ ! -s $file ]]; then
        (( ${#ports[@]} )) || [[ " ${quadlets[*]} " == *".network "* ]] || return 0
        mkdir -p "$KS_STATE_DIR" && cat /proc/sys/kernel/random/uuid > "$file.tmp" && ks_replace "$file.tmp" "$file" || return 1
    fi
    read -r tag < "$file" && [[ -n $tag ]] || return 1
    # Use ufw's own reader under its lock. It gives both families and the ports behind profiles.
    # A separate "ufw allow" after looking could replace a deny that arrived in between.
    LC_ALL=C /usr/bin/python3 -I - "kiwi-stack $tag" "${ports[*]}" "$dns" "$KS_QUADLET_DIR" "${quadlets[@]}" <<'KIWI_UFW'
from collections import defaultdict
from hashlib import sha256
import gettext
from ipaddress import ip_address, ip_network
from itertools import groupby
import json
import os
from pathlib import Path
import subprocess
import sys
from ufw.common import UFWRule
from ufw.frontend import UFWFrontend
from ufw.util import create_lock, hex_encode

gettext.install("ufw")
sys.argv[0] = sys.executable  # ufw checks the caller's file permissions. The script here comes from stdin.
tag = hex_encode(sys.argv[1])
entries, dns, folder = sys.argv[2:5]
warnings = set()
incomplete = False
anywhere = ("0.0.0.0/0", "::/0")

def failed(what, error):
    global incomplete
    incomplete = True
    warnings.add(f"{what} ({error})")

def values(file, key):
    return [s.split("=", 1)[1].strip() for s in file.read_text().splitlines() if s.startswith(key + "=")]

def inspect(file, name):
    command = ["podman", "network", "inspect", name]
    result = subprocess.run(command, capture_output=True)
    if result.returncode:
        # A new network does not exist until its unit runs.
        subprocess.run(["systemctl", "start", file.stem + "-network.service"], capture_output=True, check=True)
        result = subprocess.run(command, capture_output=True, check=True)
    found = {}
    for item in json.loads(result.stdout)[0]["subnets"]:
        net = ip_network(item["subnet"])
        gateway = ip_address(item["gateway"])
        if not net.prefixlen or gateway not in net:
            raise ValueError("invalid subnet or gateway")
        found[net] = str(gateway)
    if not found:
        raise ValueError("no subnets")
    return found

files = [Path(folder, q) for q in sys.argv[5:]]
networks = {}
gateways = {}
for file in files:
    if file.suffix == ".network":
        try:
            name = (values(file, "NetworkName") or ["systemd-" + file.stem])[-1]
            found = inspect(file, name)
            networks[name] = networks[file.name] = found
            gateways.update(found)
        except Exception as e:
            failed(file.name, e)

def span(text):
    ends = text.replace("-", ":").split(":")
    lo, hi = int(ends[0]), int(ends[-1])
    if not 1 <= lo <= hi <= 65535 or len(ends) > 2:
        raise ValueError(text)
    return range(lo, hi + 1)

# Quadlets keep the mapping even for a sleeping app. After DNAT ufw sees only the inside port.
requested = {}
for p in entries.split():
    port, _, proto = p.partition("/")
    requested[p] = span(port), (proto,) if proto else ("tcp", "udp")
bare = {int(p) for p in requested if "/" not in p}
published = defaultdict(set)
unknown_bindings = False
for file in files:
    if file.suffix != ".container":
        continue
    try:
        nets = {n for ref in values(file, "Network") for n in networks.get(ref.split(":")[0], [])}
        specs = values(file, "PublishPort")
    except Exception as e:
        failed(file.name, e)
        unknown_bindings = True
        continue
    for spec in specs:
        try:
            mapping, _, proto = spec.partition("/")
            outside, _, inside = mapping.rpartition(":")
            address, _, host = outside.rpartition(":")
            bind = ip_address(address.strip("[]")) if address else None
            outer, inner = span(host), span(inside)
            if len(outer) != len(inner) or proto not in ("", "tcp", "udp"):
                raise ValueError("unsupported port mapping")
        except Exception as e:
            failed(file.name + " PublishPort=" + spec, e)
            unknown_bindings = True
            continue
        public = not bind or bind.is_unspecified
        targets = [net for net in nets if not bind or bind.version == net.version]
        if not targets:
            if any((proto or "tcp") in protocols and outer.start < numbers.stop and numbers.start < outer.stop
                   for numbers, protocols in requested.values()):
                warnings.add("cannot match PublishPort=" + spec + " to a stack network")
            if public:
                continue
        # An empty set still records a private bind without a matching network.
        for src, dst in zip(outer, inner):
            published[src, proto or "tcp"].update((net, dst, public) for net in targets)

try:
    lock = create_lock()
    backend = UFWFrontend(False).backend
    enabled = families = (False, True) if backend.use_ipv6() else (False,)
    rules = backend.get_rules()
except Exception as e:
    print(f"warning: ufw: cannot read the firewall ({e})", file=sys.stderr)
    sys.exit(0)

# ufw matches all these fields. Include them in the mark so an edit, even to another
# perfectly ordinary port or to a copied ban, hands the rule over to the owner.
def mark(r):
    fields = (r.v6, r.direction, r.forward, r.action, r.protocol, r.src, r.sport, r.dst, r.dport,
              r.interface_in, r.interface_out, r.sapp, r.dapp, r.logtype)
    return tag + hex_encode(" " + sha256(repr(fields).encode()).hexdigest()[:16])

def managed(r):
    if r.comment != tag:
        return r.comment == mark(r)
    # Older rules have only a machine id. Recognise just the original plain allows.
    if (r.action != "allow" or r.direction != "in" or r.sport != "any" or "," in r.dport or r.interface_in or r.interface_out
            or r.sapp or r.dapp or r.logtype or r.protocol not in ("tcp", "udp", "any")):
        return False
    if r.forward:
        return (r.src in anywhere and "/" in r.dst and r.dst not in anywhere and r.dport != "any"
                or r.dst in anywhere and "/" in r.src and r.src not in anywhere and r.dport == "any")
    return (r.src in anywhere and r.dst in anywhere and r.dport != "any"
            or r.dport in ("53", "5533") and "/" in r.src and r.src not in anywhere
            and "/" not in r.dst and r.src == str(sources[id(r)]) and ip_address(r.dst) in sources[id(r)])

ours, other = [], []
ranges = {}
sources = {}
# ufw skips malformed tuples on read but rewrites the entire family on any
# change. Do not let a subsequent write erase a rule its reader skipped.
for v6 in families:
    try:
        if hasattr(backend, "files"):
            with open(backend.files["rules6" if v6 else "rules"]) as stream:
                count = sum(line.startswith("### tuple ###") for line in stream)
            if count != sum(r.v6 == v6 for r in rules):
                raise ValueError("ufw skipped a rule")
    except Exception as e:
        failed("cannot safely rewrite IPv6" if v6 else "cannot safely rewrite IPv4", e)
        families = tuple(f for f in families if f != v6)

for r in rules:
    try:
        # A family unsafe to rewrite can still contain the owner's policy for the other one.
        if r.v6 in enabled:
            ranges[id(r)] = [] if r.dport == "any" else list(map(span, r.dport.split(",")))
            sources[id(r)] = ip_network(r.src, strict=False)
            (ours if managed(r) else other).append(r)
    except Exception as e:
        failed("cannot read a rule", e)
        families = ()

def covers(r, number, proto):
    return r.protocol in ("any", proto) and (r.dport == "any" or any(number in s for s in ranges[id(r)]))

def ban(r):
    return r.action in ("deny", "reject") and r.src not in anywhere

def closes(r, number, v6):
    return (r.v6 == v6 and r.action in ("deny", "reject") and r.dport == str(number)
            and r.src in anywhere and r.dst in anywhere and r.sport == "any" and not r.interface_in
            and not r.interface_out and (r.protocol == "any" or number not in bare))

def change(rule):
    global backend
    if rule.remove:
        family = [r for r in backend.get_rules() if r.v6 == rule.v6]
        position = next((i for i, r in enumerate(family, 1) if rule.match(r) == 0), 0)
        if not position:
            return
    try:
        backend.set_rule(rule)
    except Exception:
        # set_rule updates its in-memory list before writing, and the file
        # before reloading. Reopen under the same lock before doing more work.
        backend = UFWFrontend(False).backend
        if rule.remove:
            family = [r for r in backend.get_rules() if r.v6 == rule.v6]
            if not any(rule.match(r) <= 0 for r in family):
                rule.remove = False
                rule.position = position if position <= len(family) else 0
                backend.set_rule(rule)
        raise

keep = set()
def ensure(v6, proto, port, action="allow", interface="", **kwargs):
    try:
        rule = UFWRule(action, proto, port, **kwargs)
        rule.set_v6(v6)
        rule.interface_in = interface
        rule.comment = mark(rule)
        # Match even a different comment or action. ufw would replace that rule.
        for old in ours:
            if rule.match(old) <= 0 and old.action == action:
                keep.add(id(old))
                return True
        current = [r for r in backend.get_rules() if r.v6 == v6]
        for r in current:
            if rule.match(r) <= 0:
                if action == "allow" or action == r.action:
                    return True
                if not managed(r):
                    raise ValueError("conflicting route rule")
                break  # With no position ufw replaces our old ban in place.
        else:
            if action != "allow":
                rule.position = next((i for i, r in enumerate(current, 1)
                                      if r.forward and r.action == "allow" and managed(r)), 0)
        change(rule)
        if not any(rule.match(r) == 0 for r in backend.get_rules()):
            raise ValueError("ufw skipped the rule")
        return True
    except Exception as e:
        failed(f"cannot {action} {port}/{proto} on {kwargs.get('dst', anywhere[v6])}", e)
        return False

# Aardvark reads containers.conf when it starts. Keep both ports during a
# transition and retire the old one only after seeing the new listener.
listeners = defaultdict(set)
if gateways:
    try:
        for line in subprocess.check_output(["ss", "-Hlunp"], text=True, stderr=subprocess.PIPE).splitlines():
            if "aardvark-dns" in line:
                address, _, port = line.split()[3].rpartition(":")
                if port in ("53", "5533"):
                    listeners[address.split("%")[0].strip("[]")].add(port)
    except Exception as e:
        # With no listener information the loop below keeps both ports on every
        # current gateway. A removed bridge must still lose its old allows.
        if os.environ.get("KS_BRIDGE_FIREWALL") == "1":
            warnings.add(f"cannot check aardvark-dns ({e})")
        else:
            failed("cannot check aardvark-dns", e)

for net, gateway in gateways.items():
    v6 = net.version == 6
    if v6 not in families:
        continue
    live = listeners[gateway]
    for r in ours:
        if not r.forward and r.src == str(net) and r.dst == gateway and (dns not in live or r.dport in live):
            keep.add(id(r))
    for proto in ("udp", "tcp"):
        for port in sorted(live | {dns}):
            if not any(not r.forward and r.direction == "in" and r.v6 == v6 and r.dst == gateway
                       and covers(r, int(port), proto) for r in other):
                ensure(v6, proto, port, src=str(net), dst=gateway)
    if any(r.forward and r.dport == "any" and r.src not in anywhere
           and sources[id(r)].overlaps(net) for r in other):
        keep.update(id(r) for r in ours if r.forward and r.src == str(net) and r.dport == "any")
    else:
        ensure(v6, "any", "any", src=str(net), forward=True)

def runs(numbers):
    for _, run in groupby(enumerate(sorted(numbers)), lambda pair: pair[1] - pair[0]):
        ports = [n for i, n in run]
        yield str(ports[0]) if len(ports) == 1 else "%d:%d" % (ports[0], ports[-1])

# A bare port means both protocols. A private UDP binding says nothing about TCP,
# and a binding for one number in a range says nothing about its neighbours.
opened = set()
incoming = [r for r in other if not r.forward and r.direction == "in"]
def owners(n, proto):
    return [r for r in incoming if covers(r, n, proto) and (r.dport != "any" or r.action != "allow")]

for p, (numbers, protocols) in requested.items():
    allowed = defaultdict(set)
    owned = False
    for n in numbers:
        policies = {proto: owners(n, proto) for proto in protocols}
        private = any(not ban(r) for policy in policies.values() for r in policy)
        owned |= private
        for proto in protocols:
            key = n, proto
            bindings = published.get(key, () if unknown_bindings else None)
            if bindings:
                opened.add(key)
                if any(not public for _, _, public in bindings):
                    warnings.add(f"check the specific host address for {n}/{proto}")
            policy = policies[proto]
            for v6 in families:
                old = [r for r in ours if not r.forward and r.v6 == v6 and r.src in anywhere and covers(r, n, proto)]
                if private:
                    if not any(closes(r, n, v6) for r in policy):
                        keep.update(map(id, old))
                    continue
                if bindings is not None and not any(public and (net.version == 6) == v6 for net, _, public in bindings):
                    continue
                if old and any(r.v6 == v6 and rules.index(r) > rules.index(old[0]) for r in policy):
                    warnings.add(f"put your ban before the existing allow for {n}/{proto}")
                allowed[v6, proto].add(n)
    if owned:
        print(":: ufw already has your own rule for %s, leaving that port to you" % p)
    for v6 in families:
        if allowed[v6, "tcp"] and allowed[v6, "udp"]:
            ensure(v6, "any", p)
        else:
            for proto in ("tcp", "udp"):
                for part in runs(allowed[v6, proto]):
                    ensure(v6, proto, part)

# Several host ports can become the same port on the bridge. Only copy a decision that holds for all of them.
routes = defaultdict(set)
for key, targets in published.items():
    number, proto = key
    for net, inside, public in targets:
        if (net.version == 6) in families:
            routes[net, proto, inside].add(number if public and key in opened else None)

# A held restart can leave the quadlet ahead of the running container for several applies.
# Keep serving its old port under the same host policy, without opening anything from ps alone.
previous = [r for r in ours if r.v6 in families and r.forward and r.action == "allow" and r.dport != "any"]
if networks and previous:
    try:
        services = {f.stem for f in files if f.suffix == ".container"}
        for app in json.loads(subprocess.check_output(["podman", "ps", "--format", "json"], stderr=subprocess.PIPE)):
            if services.isdisjoint(app["Names"]):
                continue
            nets = {n for name in app.get("Networks") or [] for n in networks.get(name, ())}
            for port in app.get("Ports") or []:
                if port["host_ip"] and not ip_address(port["host_ip"]).is_unspecified:
                    continue
                proto = port["protocol"]
                for offset in range(port["range"]):
                    inside = port["container_port"] + offset
                    for net in nets:
                        if any(r.dst == str(net) and covers(r, inside, proto) for r in previous):
                            routes[net, proto, inside].add(port["host_port"] + offset)
    except Exception as e:
        failed("cannot check running ports", e)

def route_policy(net, proto, inside, hosts):
    if None in hosts:
        return "private and public ports share a destination"
    v6 = net.version == 6
    for r in other:
        if not r.forward or not covers(r, inside, proto):
            continue
        dst = ip_network(r.dst, strict=False)
        if r.v6 != v6 and r.dport != "any" and (r.dst in anywhere or any(
                dst.overlaps(peer) for subnets in networks.values() if net in subnets for peer in subnets)):
            return "your route rule is for the other address family"
        if dst.overlaps(net):
            return "your route rule already covers it"
    bans = {}
    for n in hosts:
        policy = owners(n, proto)
        if any(r.action == "limit" for r in policy):
            return "set the rate limit by hand"
        local = [r for r in policy if r.v6 == v6]
        if any(not ban(r) for r in policy) and all(ban(r) for r in local):
            return "your rule is for the other address family"
        for r in local:
            if r.dst not in anywhere or not all(covers(r, h, proto) for h in hosts):
                return "cannot distinguish original destinations"
            if ban(r):
                if any(a.action == "allow" and a.dport == "any" and covers(a, n, proto)
                       and sources[id(a)].overlaps(sources[id(r)]) for a in incoming[:incoming.index(r)]):
                    return "an earlier allow may override your ban"
                bans.setdefault((r.src, r.sport, r.interface_in), r.action)
            elif r.action != "allow" or r.src not in anywhere or r.interface_in or r.sport != "any":
                return "your incoming rule restricts it"
    return {(action, *key) for key, action in bans.items()}

groups = defaultdict(set)
for (net, proto, inside), hosts in routes.items():
    if hosts == {None}:
        continue
    try:
        v6 = net.version == 6
        if None not in hosts and all(any(closes(r, n, v6) for r in owners(n, proto)) for n in hosts):
            continue
        policy = route_policy(net, proto, inside, hosts)
        if isinstance(policy, str):
            ports = ", ".join(map(str, sorted(hosts - {None})))
            warnings.add(f"host port {ports}: allow only the intended traffic to {inside}/{proto} on {net} by hand ({policy})")
            keep.update(id(r) for r in ours if r.forward and r.dst == str(net) and covers(r, inside, proto))
            continue
        for ban_spec in policy | {None}:
            groups[net, proto, ban_spec].add(inside)
    except Exception as e:
        failed(f"{inside}/{proto} on {net}", e)

# Install bans first. If one fails, no new allow depending on it may follow.
for (net, proto, spec), numbers in groups.items():
    if spec:
        action, src, sport, interface = spec
        for part in runs(numbers):
            if not ensure(net.version == 6, proto, part, action, interface, forward=True, src=src, dst=str(net), sport=sport):
                groups[net, proto, None].difference_update(span(part))
for (net, proto, spec), numbers in groups.items():
    if not spec:
        for part in runs(numbers):
            ensure(net.version == 6, proto, part, forward=True, dst=str(net))

# Never delete to move an allow. If any input or replacement was missing
# we cannot safely tell which of the previous rules have become obsolete.
if not incomplete:
    for old in sorted(ours, key=lambda r: r.action != "allow"):
        try:
            if id(old) not in keep and (old.action == "allow" or not incomplete):
                old.remove = True
                change(old)
        except Exception as e:
            failed("cannot remove an obsolete rule", e)
if warnings:
    print("warning: ufw: " + ", ".join(sorted(warnings)) + ". Check the rules with ufw show added.", file=sys.stderr)
KIWI_UFW
}
ks_firewall_open() { # PORT/PROTO...
    if systemctl is-active -q firewalld 2>/dev/null; then
        (( ! ${KS_STACK_ONLY:-0} )) || return 0
        local ports=()
        mapfile -t ports < <(ks_firewall_ports firewalld "$@")
        (( ${#ports[@]} )) || return 0
        # Each port into the permanent and the running configuration, and no reload: a reload
        # throws away what only the running one holds, and that was the stack network netavark
        # made a trusted source when the stack started. The containers stayed up and could no
        # longer ask their DNS: every proxied site answered 502 two minutes after an apply
        # (lemonaide, 27 Nov 2026).
        # Asked once what is open in each, then only what is missing is added: four questions a
        # port took twelve seconds of every apply on a machine with fifteen ports.
        local p kept now zone
        zone=$(ks_fw_default_zone)
        kept=" $(ks_fw_list ports "$zone" permanent | tr '\n' ' ') "
        now=" $(ks_fw_list ports "$zone" runtime | tr '\n' ' ') "
        for p in "${ports[@]}"; do
            [[ $kept == *" $p "* ]] || firewall-cmd -q --permanent --add-port="$p"
            [[ $now == *" $p "* ]] || firewall-cmd -q --add-port="$p"
        done
    elif command -v ufw >/dev/null 2>&1; then
        # A held bridge still serves the old ports. Its rules change only after removal.
        if [[ ${KS_BRIDGE_FIREWALL:-0} == 0 && ${KS_STACK_RUNTIME:-} == podman ]] && ks_podman_network_due; then return 0; fi
        local status
        if ! status=$(LC_ALL=C ufw status 2>/dev/null); then
            ks_warn "ufw did not answer: the stack's firewall rules could not be checked"
        elif LC_ALL=C grep -Eq '^Status:[[:space:]]+active[[:space:]]*$' <<<"$status"; then
            ks_ufw_ports "$@" || ks_warn "ufw could not set the stack's rules: check the ports and apply again"
        elif ! LC_ALL=C grep -Eq '^Status:[[:space:]]+inactive[[:space:]]*$' <<<"$status"; then
            ks_warn "ufw did not say whether it is active: the stack's firewall rules could not be checked"
        fi
    fi
}

ks_stack_subnets() { # [own]: the container networks as their quadlets name them, one subnet per line; own: only those a person made
    local q
    for q in "${KS_QUADLET_DIR:-/etc/containers/systemd}"/*.network; do
        [[ -f $q ]] && { [[ ${1:-} != own ]] || ! grep -qsF '# kiwi-server stack' "$q"; } && sed -n 's/^Subnet=//p' "$q"
    done
    return 0
}
ks_firewall_trust_stack() { # the stack network stays a trusted source, whoever reloads firewalld
    [[ $KS_STACK_RUNTIME == podman ]] || return 0
    systemctl is-active -q firewalld 2>/dev/null || return 0
    # netavark adds it to the running configuration only, when a container starts: a reload
    # (ours once, a package's, a person's) forgot it until the next start. Kept in the permanent
    # one too; and put back into the running one, which repairs a machine a reload already hit.
    local s kept now
    kept=" $(ks_fw_list sources trusted permanent | tr '\n' ' ') "
    now=" $(ks_fw_list sources trusted runtime | tr '\n' ' ') "
    while read -r s; do
        [[ -n $s ]] || continue
        [[ $kept == *" $s "* ]] \
            || { ks_say "firewalld: the stack network $s stays trusted across a reload"
                 firewall-cmd -q --permanent --zone=trusted --add-source="$s"; }
        [[ $now == *" $s "* ]] || firewall-cmd -q --zone=trusted --add-source="$s"
    done < <(ks_stack_subnets)
}

ks_firewall_trust_mesh() { # the mesh is as trusted as the stack network itself
    [[ -n ${KS_STACK_MESH_SUBNET:-} && -n ${KS_STACK_MESH_VIA:-} && $KS_STACK_RUNTIME == podman ]] || return 0
    # A mesh client's connection to a service here is DNAT'd inside the VPN client
    # and goes to the container straight over the bridge; the container answers
    # through its gateway, the host, which routes the mesh back into the VPN
    # client. The host's conntrack saw only the reply and dropped it as invalid —
    # netavark's own forward chain does that on every podman host, firewalld on
    # top where it runs (found with the first device, problem 57). So the host
    # tracks the bridged traffic too, and where firewalld is, the mesh is a
    # trusted source like the stack network netavark already put there.
    modprobe br_netfilter 2>/dev/null || true
    # (whole, and only when they differ, as the stack's own two: ks_stack_host_prep)
    echo br_netfilter | ks_write /etc/modules-load.d/kiwi-br_netfilter.conf 0644
    printf '%s\n' '# kiwi-server stack: the host tracks bridged container traffic (problem 57)' \
        'net.bridge.bridge-nf-call-iptables = 1' | ks_write /etc/sysctl.d/91-kiwi-mesh.conf 0644
    sysctl -q -w net.bridge.bridge-nf-call-iptables=1 2>/dev/null || true
    systemctl is-active -q firewalld 2>/dev/null || return 0
    ks_fw_trust_mesh_source
}
ks_fw_trust_mesh_source() {
    if [[ " $(ks_fw_list sources trusted permanent | tr '\n' ' ') " != *" $KS_STACK_MESH_SUBNET "* ]]; then
        firewall-cmd -q --permanent --zone=trusted --add-source="$KS_STACK_MESH_SUBNET"
    fi
    if [[ " $(ks_fw_list sources trusted runtime | tr '\n' ' ') " != *" $KS_STACK_MESH_SUBNET "* ]]; then
        ks_say "firewalld: the mesh $KS_STACK_MESH_SUBNET is trusted like the stack network"
        firewall-cmd -q --zone=trusted --add-source="$KS_STACK_MESH_SUBNET"
    fi
}

# The groups of the home network (kiwi-server docs/design/lans.md): what each may open on this
# machine. KS_STACK_LAN_RULES: "SUBNET all|none|tcp:443,udp:51820,…" per group. Only what is
# addressed to this machine is looked at (published container ports too: before their DNAT);
# DNS, DHCP and ping stay open to everyone, and answers to what this machine started come back.
# A group is an IPv4 range, and a device has IPv6 addresses beside it that name no group (its
# link-local one, one the site's router gave it). So over IPv6 nobody's group is known, and only
# what every group may open is open there: a group gets nothing over IPv6 that its rule refuses.
# What the machine sends to itself is no group's, at whatever address.
# What is sent to everybody on the LAN (a broadcast address, a multicast group) is addressed to this machine too, and is
# looked at like what is sent to its own address: a group's rule holds for it. So is what is sent to an anycast address
# of the machine: one that forwards IPv6 has the router address of each of its subnets (PREFIX::). What the network
# itself needs comes through for every device, before the groups: neighbour discovery and router messages (ICMPv6), DHCP
# and DHCPv6, IGMP, and the VRRP of a pair of gateways (protocols 2 and 112), whose other machine may have an address
# inside a group's range. mDNS and the like (UDP 5353) reach the machine from a group that may open that port, and over
# IPv6 when every group may.
# Two chains with the same rules. `pre` (prerouting, before the DNAT of a published container port) looks at what is
# addressed to the machine's own addresses. `everybody` (input) looks at what is sent to everybody: there only the
# machine's own copy passes. In prerouting a machine that bridges its LAN (virtual machines; br_netfilter, which a
# podman node with a route into the mesh loads) would judge the frames it only carries from one port to another too.
# What the machine sends to everybody itself comes back to its own programs through these hooks, with the LAN card as
# its interface and its own address as its source, which may lie inside a group's range: that is no group's. A device
# that only claims the machine's address is not the machine: over IPv4 the kernel refuses such a datagram before the
# input hook; over IPv6 it does not, so `pre` drops it, told apart by the path back (fib saddr . iif: the kernel
# answers it for a datagram it loops back itself, and not for one with a local source that came in).
ks_lan_nft() { # the nftables ruleset on stdout: replaces the table kiwi_lan in one transaction
    local port subnet forward=() r net ports p mine six='' kept limited=0 claimed='' rules=()
    rules=('    iifname "lo" accept' \
        '    ct state established,related accept' \
        '    meta l4proto { icmp, ipv6-icmp, 2, 112 } accept' \
        '    udp dport { 53, 67, 68, 123 } accept' \
        '    tcp dport 53 accept' \
        '    meta nfproto ipv6 udp dport { 546, 547 } accept')
    for r in "${KS_STACK_LAN_RULES[@]}"; do
        net=${r%% *}; ports=${r#* }
        if ! [[ $net =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]] || (( 10#${net#*/} > 32 )); then
            ks_warn "The LAN subnet $net is invalid. Its rule was skipped."; continue
        fi
        for p in ${net//[.\/]/ }; do (( 10#$p <= 255 )) || { ks_warn "The LAN subnet $net is invalid. Its rule was skipped."; continue 2; }; done
        if [[ $ports == all ]]; then forward+=("    ip saddr $net accept")
        else forward+=("    ip saddr $net drop"); fi
        mine=' '
        case $ports in
            all) rules+=("    ip saddr $net accept"); continue ;;
            none) rules+=("    ip saddr $net drop") ;;
            *)  for p in ${ports//,/ }; do
                    if [[ ! $p =~ ^(tcp|udp):[0-9]+(-[0-9]+)?$ ]]; then ks_warn "The LAN port $p is invalid. It was skipped."; continue; fi
                    port=$(ks_firewall_ports firewalld "${p#*:}/${p%%:*}")
                    [[ -n $port ]] || continue
                    p=${p%%:*}:${port%/*}
                    rules+=("    ip saddr $net ${p%%:*} dport ${p#*:} accept")
                    mine+="$p "
                done
                rules+=("    ip saddr $net drop") ;;
        esac
        # over IPv6: what this group and every one before it may open
        if (( limited )); then
            kept=' '
            for p in $six; do if [[ $mine == *" $p "* ]]; then kept+="$p "; fi; done
            six=$kept
        else
            six=$mine; limited=1
        fi
    done
    if (( limited )); then
        for p in $six; do rules+=("    meta nfproto ipv6 ${p%%:*} dport ${p#*:} accept"); done
        rules+=('    meta nfproto ipv6 drop')
        # (IPv6 is limited: what claims the machine's own address and did not come from it goes here, see above)
        claimed='    meta nfproto ipv6 meta l4proto != ipv6-icmp fib daddr type { multicast, anycast } fib saddr type local fib saddr . iif oif missing drop'
    fi
    printf '%s\n' 'table inet kiwi_lan' 'delete table inet kiwi_lan' 'table inet kiwi_lan {' '  chain pre {' \
        '    type filter hook prerouting priority -160; policy accept;' ${claimed:+"$claimed"} \
        '    fib daddr type != local accept' \
        "${rules[@]}" '  }' '  chain everybody {' \
        '    type filter hook input priority -160; policy accept;' \
        '    fib daddr type != { broadcast, multicast, anycast } accept' \
        '    fib saddr type local accept' \
        "${rules[@]}" '  }'
    # Direct routes to a bridge bypass both input and the host's published ports. Keep the first matching group.
    # (only to a person's own networks: to the stack's nobody goes directly, whatever the group: kiwi_inner)
    local subnets own=()
    if (( limited )) && [[ ${KS_STACK_RUNTIME:-} == podman ]]; then mapfile -t own < <(ks_stack_subnets own | grep '^[0-9.]*/' || true); fi
    if (( ${#own[@]} )); then
        printf '%s\n' '  chain groups {' "${forward[@]}" '  }'
        printf '%s\n' '  chain routed {' '    type filter hook forward priority -10; policy accept;'
        # VPN and linked networks can enter through a stack bridge with their original source address.
        # Exempt all stack sources before testing any destination, including across bridges.
        printf '%s\n' '    iifname "podman*" accept' '    iifname "knet*" accept' '    iifname "kiwi-mesh-*" accept' \
            '    ct direction reply accept'
        mapfile -t subnets < <(ks_stack_subnets)
        for subnet in "${subnets[@]}" ${KS_STACK_MESH_SUBNET:-}; do
            [[ $subnet != *.*/* ]] || echo "    ip saddr $subnet accept"
        done
        for subnet in "${own[@]}"; do
            [[ $subnet == *.*/* ]] || continue
            # (a test of the bit: a connection to a published port has more of them set)
            printf '    ct state new ct status and dnat == 0 ip daddr %s jump groups\n' "$subnet"
        done
        echo '  }'
    fi
    echo '}'
}

ks_nft_loaded() { # NFT TABLE: the sum of the table as the kernel has it now, without its counters; 1: it has none
    local t
    t=$("$1" -s list table inet "$2" 2>/dev/null) && [[ -n $t ]] && sha256sum <<<"$t"
}
ks_nft_keep() { # NFT TABLE FILE NAME: FILE.new becomes FILE and the kernel's TABLE. KS_NFT_KEPT: loaded, same, refused (as before) or unwritten (FILE is as before)
    local nft=$1 table=$2 f=$3 sum
    # As they are, and the kernel has them as they were loaded: left alone. Until 0.9.86 every apply wrote the file and
    # replaced the table, changed or not. That the table is there says too little: emptied, or with a rule taken out
    # by hand, it would stay so (the review of this change). FILE.loaded is the sum of the table right after its load
    if cmp -s "$f.new" "$f" && sum=$(ks_nft_loaded "$nft" "$table") && [[ $sum == "$(cat "$f.loaded" 2>/dev/null)" ]]; then
        rm -f "$f.new"; KS_NFT_KEPT=same; return 0
    fi
    # (on the disk first: with a full one the kernel would have rules that the next start does not)
    if ! ks_sync "$f.new"; then rm -f "$f.new"; KS_NFT_KEPT=unwritten; return 0; fi
    if ! "$nft" -c -f "$f.new" || ! "$nft" -f "$f.new"; then
        rm -f "$f.new"
        ks_warn "nft rejected the $4. The previous rules are unchanged."
        KS_NFT_KEPT=refused; return 0
    fi
    rm -f "$f.loaded"                # (a run cut off between the file and its load leaves none: the next one loads)
    if ! ks_replace "$f.new" "$f"; then rm -f "$f.new"; KS_NFT_KEPT=unwritten; return 0; fi
    if sum=$(ks_nft_loaded "$nft" "$table"); then printf '%s\n' "$sum" > "$f.loaded" || rm -f "$f.loaded" || true; fi
    KS_NFT_KEPT=loaded
}
ks_firewall_lan() { # the table kiwi_lan, kept across reboots by kiwi-lan.service; none: gone
    local f=${KS_LAN_FILE:-/etc/kiwi-server/lan.nft} nft
    nft=$(command -v nft || true)
    if [[ ${#KS_STACK_LAN_RULES[@]} -eq 0 ]]; then
        if [[ -f $f ]]; then
            ks_say "the groups of the home network: none any more"
            [[ -n $nft ]] && "$nft" delete table inet kiwi_lan 2>/dev/null || true
            ks_disable kiwi-lan.service
            rm -f "$f" "$f.loaded" "${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-lan.service"
        fi
        return 0
    fi
    [[ -n $nft ]] || { ks_warn "no nft here: the groups of the home network are not kept on this machine"; return 0; }
    install -d -m 0755 "$(dirname "$f")"
    ks_lan_nft > "$f.new"
    ks_nft_keep "$nft" kiwi_lan "$f" "LAN rules"
    case $KS_NFT_KEPT in
        unwritten) ks_die "The LAN rules could not be written to $f. The next start of the machine would not have them." ;;
        refused) return 0 ;;
        loaded) ks_say "the groups of the home network: ${#KS_STACK_LAN_RULES[@]} kept on this machine (nftables kiwi_lan)" ;;
    esac
    ks_unit kiwi-lan.service <<UNIT
[Unit]
Description=kiwi-server: what the groups of the home network may open here
DefaultDependencies=no
After=nftables.service
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft -f $f

[Install]
WantedBy=multi-user.target
UNIT
    ks_enable kiwi-lan.service 2>/dev/null || true
}

# The stack's network is for the machine's own containers. From outside the machine a container is reached at the ports the stack
# publishes (their DNAT marks the connection) and it gets the answers to what it asked; nothing else goes to its address, and nothing
# comes in from outside with such an address as its source, or for 127.0.0.1. Only the stack's own subnets are looked at: not another container
# network's, nor what else the machine forwards (a gateway's LAN, the VPN, virtual machines). A drop counts whatever the chains of
# podman, docker, firewalld or ufw accept.
ks_inner_look() { # the stack's networks as their files name them: "name NAME", "net SUBNET" and "own INTERFACE" lines. 1: a file could not be read
    local q stem dir=${KS_STACK_DIR:-} rt=${KS_STACK_RUNTIME:-}
    for q in "${KS_QUADLET_DIR:-/etc/containers/systemd}"/*.network; do
        [[ -f $q ]] && grep -qsF '# kiwi-server stack' "$q" || continue       # (a person's own network is not the stack's)
        stem=${q##*/}
        awk -F= -v name="systemd-${stem%.network}" '$1 == "NetworkName" {name = $2} $1 == "Subnet" {print "net " $2}
            $1 == "InterfaceName" {print "own " $2} END {print "name " name}' "$q" || return 1
    done
    if [[ -f $KS_STACK_ENV ]]; then dir=${dir:-$(ks_env_read STACK_DIR)} rt=${rt:-$(ks_env_read STACK_RUNTIME)}; fi
    [[ $rt != podman && -n $dir && -f $dir/docker-compose.yml ]] || return 0
    # (a network without a name for its bridge: docker calls it br- and 12 digits of an id that is new each time the network is made)
    awk -v project="$(ks_compose_project "$dir")" '
        function ends(  i) {
            if (key != "" && !other) {
                print "name " (name != "" ? name : project "_" key)
                if (!named) for (i = 1; i <= 16; i++) print "own br-" substr("0123456789abcdef", i, 1) "*"
            }
            key = name = ""; other = named = 0
        }
        /^[^ #]/ {ends(); on = /^networks:/; next}
        !on {next}
        {gsub(/["\047]/, ""); sub(/ +#.*$/, ""); sub(/^ +- +/, "      "); what = $0; sub(/^[^:]*: */, "", what)}
        /^  [^ #]/ {ends(); key = $1; sub(/:$/, "", key)}
        /^    name:/ {name = what}
        /^    external: *true/ {other = 1}      # (somebody else made it)
        $1 == "subnet:" {print "net " what}
        $1 == "com.docker.network.bridge.name:" {print "own " what; named = 1}
        END {ends()}' "$dir/docker-compose.yml"
}
ks_inner_runs() { # RUNTIME NAME...: "bridge INTERFACE" for each bridge network there is, a person's own too, and "net SUBNET" for the subnets of those
    # called NAME. 1: the runtime did not answer
    local rt=$1 format='{{.Name}} {{or .NetworkInterface "-"}}{{range .Subnets}} {{.Subnet}}{{end}}' all out name bridge nets net
    shift
    [[ $rt == podman || $rt == docker ]] || return 0
    [[ $rt == podman ]] || format='{{.Name}} {{with index .Options "com.docker.network.bridge.name"}}{{.}}{{else}}br-{{slice .ID 0 12}}{{end}}{{range .IPAM.Config}} {{.Subnet}}{{end}}'
    all=$("$rt" network ls -q --filter driver=bridge 2>/dev/null) || return 1
    [[ -n $all ]] || return 0
    mapfile -t all <<<"$all"
    out=$("$rt" network inspect --format "$format" "${all[@]}" 2>/dev/null) || return 1
    while read -r name bridge nets; do
        [[ $bridge == - ]] || echo "bridge $bridge"
        [[ " $* " == *" $name "* ]] || continue
        for net in $nets; do echo "net $net"; done
    done <<<"$out"
}
ks_inner_beside() { # the other runtime, when it has networks of a person's own
    if [[ ${KS_STACK_RUNTIME:-} == podman ]]; then if systemctl is-active -q docker.service 2>/dev/null; then echo docker; fi
    elif [[ ${KS_STACK_RUNTIME:-} == docker ]] && command -v podman >/dev/null && compgen -G "${KS_PODMAN_NETWORKS:-/etc/containers/networks}/*.json" >/dev/null; then echo podman; fi
}
ks_inner_had() { # the same lines from the rules that are installed
    sed -n -e 's/^    ip6* daddr \([^ ]*\) jump stack$/net \1/p' -e 's/^    iifname "\([^"]*\)" accept$/bridge \1/p' "$1" 2>/dev/null || true
}
ks_inner_containers() { # INTERFACE: are only containers on this bridge? One with a card of the machine or a virtual machine on it is a LAN's
    local port
    for port in "${KS_SYS_NET:-/sys/class/net}/$1/brif"/*; do
        [[ ! -e $port || ${port##*/} == veth* ]] || return 1
    done
}
ks_inner_nft() { # "net SUBNET", "own INTERFACE" and "bridge INTERFACE" lines on stdin (the last counts with nothing but containers on it)
    # -> the nftables ruleset: replaces the table kiwi_inner in one transaction
    local kind what nets=() own=('podman*' 'cni-podman*' docker0 'knet-*')
    while read -r kind what; do
        case $kind in
            net) if [[ $what =~ ^[0-9.]+/[0-9]+$ ]]; then nets+=("ip|$what")
                 elif [[ $what =~ ^[0-9a-fA-F:]+:[0-9a-fA-F:.]*/[0-9]+$ ]]; then nets+=("ip6|$what")
                 else ks_warn "The subnet $what of the stack's network is invalid. It was skipped."; fi ;;
            own|bridge) case $what in podman*|cni-podman*|docker0|knet-*) continue ;; esac
                [[ $what =~ ^([a-zA-Z0-9_.-]+|br-[0-9a-f]\*)$ && " ${own[*]} " != *" $what "* ]] || continue
                if [[ $kind == own || $what == *'*' ]] || ks_inner_containers "$what"; then own+=("$what"); fi ;;
        esac
    done < <(LC_ALL=C sort -u)
    (( ${#nets[@]} )) || return 0
    # (what the machine sends to itself comes by lo, from its own address on a bridge too)
    printf '%s\n' 'table inet kiwi_inner' 'delete table inet kiwi_inner' 'table inet kiwi_inner {' '  chain claimed {' '    iifname "lo" return'
    printf '    iifname "%s" return\n' "${own[@]}"
    # What is for the machine itself from a card whose subnet has that address is no forgery: the machine's LAN can have the subnet of a stack
    # that does not run (multicast: IPv6 asks for an address that way). Only then: a forged packet that is passed on before the bridge is there
    # would be remembered as a container's question
    printf '%s\n' '    fib daddr type { local, broadcast, multicast } fib saddr . iif oif exists return' '    counter drop' '  }' \
        '  chain claims {' '    type filter hook prerouting priority raw; policy accept;'
    for what in "${nets[@]}"; do echo "    ${what%|*} saddr ${what#*|} jump claimed"; done
    # (a port published at 127.0.0.1 only is the machine's own: the runtime's DNAT would take a packet from outside there as well.
    # Before that DNAT; for ::1 the kernel does it)
    printf '%s\n' '  }' '  chain loopback {' '    type filter hook prerouting priority raw; policy accept;' '    iifname != "lo" ip daddr 127.0.0.0/8 counter drop'
    printf '%s\n' '  }' '  chain stack {'
    printf '    iifname "%s" accept\n' "${own[@]}"
    # (nobody outside has an address of the machine; over IPv4 the kernel refuses it)
    printf '%s\n' '    fib saddr type local counter drop' '    ct direction reply accept' '    ct status and dnat != 0 accept' '    counter drop' '  }' \
        '  chain routed {' '    type filter hook forward priority -10; policy accept;'
    for what in "${nets[@]}"; do echo "    ${what%|*} daddr ${what#*|} jump stack"; done
    printf '%s\n' '  }' '}'
}
# The table kiwi_inner, kept across reboots by kiwi-inner.service; no network of the stack: gone. Before the stack starts it takes what the
# files say, what runs, and what the installed table has: a change can wait for the update window on the old network, and a runtime can
# fail to answer. `settled`, once the networks are made: what only the old table had goes, unless a change still waits.
# Nothing in here ends an apply or keeps the stack from its start.
ks_firewall_inner() { # [settled]
    local f=${KS_INNER_FILE:-/etc/kiwi-server/inner.nft} unit=${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-inner.service nft look runs rt names=() had=1 gone=0
    [[ -z ${KS_INNER_FAILED:-} ]] || return 0           # (said already, by this apply)
    if [[ ${1:-} == settled && ! -s $KS_PENDING && ! -e $(ks_pending_whole) ]]; then had=0; fi       # (docker's note can be empty)
    if ! look=$(trap - ERR; ks_inner_look); then had=1; ks_warn "The files of the stack's network could not be read."
    elif [[ -z $look ]]; then gone=1; fi
    mapfile -t names < <(sed -n 's/^name //p' <<<"$look" | sort -u)
    for rt in "${KS_STACK_RUNTIME:-}" $(ks_inner_beside); do
        if runs=$(trap - ERR; ks_inner_runs "$rt" "${names[@]}"); then look+=$'\n'$runs
        else
            had=1
            [[ ${1:-} != settled ]] || ks_warn "$rt did not say which networks it has: the rules of the stack's network keep what they had. The next apply asks again."
        fi
        names=()
    done
    nft=$(command -v nft || true)
    if (( gone )) || [[ $look != *"net "* && $had == 0 ]]; then
        if (( gone )) && [[ -f $f ]]; then
            [[ -z $nft ]] || "$nft" delete table inet kiwi_inner 2>/dev/null || true
            ks_disable --now kiwi-inner.service
            rm -f "$f" "$f.loaded" "$unit"
            KS_RELOAD_DUE=1
        fi
        return 0
    fi
    (( ! had )) || look+=$'\n'$(ks_inner_had "$f")
    look=$(ks_inner_nft <<<"$look") || true
    [[ -n $look ]] || return 0
    if [[ -z $nft && ${1:-} != settled ]] && (( ! ${KS_STACK_ONLY:-0} )) && ks_is_debian; then (ks_apt nftables) || true; nft=$(command -v nft || true); fi
    if [[ -z $nft ]]; then
        ks_warn "no nft on this machine: the stack's network is not closed to the machine's LAN. Install nftables. The next apply tries again"
        KS_INNER_FAILED=1; return 0
    fi
    if install -d -m 0755 "$(dirname "$f")" && printf '%s\n' "$look" > "$f.new"; then ks_nft_keep "$nft" kiwi_inner "$f" "rules of the stack's network"
    else rm -f "$f.new"; KS_NFT_KEPT=unwritten; fi
    case $KS_NFT_KEPT in
        unwritten) ks_warn "The rules of the stack's network could not be written to $f. The next apply tries again."; KS_INNER_FAILED=1; return 0 ;;
        refused) ks_warn "The stack's network is not closed to the machine's LAN as it should be. The next apply tries again."; KS_INNER_FAILED=1; return 0 ;;
        loaded) ks_say "the stack's network: closed to the machine's LAN, except for the published ports (nftables kiwi_inner)" ;;
    esac
    # Debian's own nftables.service empties every table when it restarts or reloads: this one comes after it each time
    if ! ks_write "$unit" 0644 <<UNIT || ! ks_reload || ! ks_enable --now kiwi-inner.service; then
[Unit]
Description=kiwi-server: the stack's network is closed to the machine's LAN
DefaultDependencies=no
After=nftables.service
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft -f $f
ExecReload=$nft -f $f

[Install]
WantedBy=multi-user.target
UNIT
        ks_warn "kiwi-inner.service could not be set up: the next start of the machine has no rules for the stack's network. The next apply tries again."
        KS_INNER_FAILED=1
    fi
}

ks_vlan_name() { # PARENT ID   — the tagged interface's name: eth0.20, or vlan20 where that is too long
    local n="$1.$2"
    (( ${#n} <= 15 )) && echo "$n" || echo "vlan$2"
}

ks_vlan_lines() { # KS_STACK_VLANS ("ID ADDRESS [PARENT]") as "PARENT ID ADDRESS NAME"; no parent: the default route's card
    local v id addr parent def
    [[ -v KS_STACK_VLANS ]] || return 0          # a bundle from before 0.9.18
    def=$(ip -o -4 route show default 2>/dev/null | awk '{print $5; exit}')
    for v in "${KS_STACK_VLANS[@]}"; do
        read -r id addr parent <<<"$v"
        parent=${parent:-$def}
        if [[ ! $id =~ ^[0-9]+$ ]] || (( id < 1 || id > 4094 )) || [[ ! $addr =~ ^[0-9.]+/[0-9]+$ ]]; then
            ks_warn "vlan $v: not ID ADDRESS/PREFIX, left out"; continue
        fi
        [[ -n $parent ]] || { ks_warn "vlan $id: no card named and no default route to find one, left out"; continue; }
        echo "$parent $id $addr $(ks_vlan_name "$parent" "$id")"
    done
}

KS_VLANS_UP='#!/bin/bash
# kiwi-server: this machine'"'"'s tagged interfaces (network.vlans in the fleet file), kept by
# kiwi-vlans.service. Each line of the file: PARENT ID ADDRESS NAME. No default route on them.
f=${1:-/etc/kiwi-server/vlans}
rc=0
while read -r parent id addr name; do
    [[ -n ${name:-} && ${parent:0:1} != "#" ]] || continue
    # at boot this runs before the network: a tagged interface comes up only on a card that is up
    ip link set dev "$parent" up || rc=1
    if ! ip link show dev "$name" >/dev/null 2>&1; then
        ip link add link "$parent" name "$name" type vlan id "$id" || { rc=1; continue; }
    fi
    ip addr replace "$addr" dev "$name" || rc=1
    ip link set dev "$name" up || rc=1
done < "$f"
exit $rc
'

ks_vlans() { # the tagged interfaces of KS_STACK_VLANS, kept across reboots by kiwi-vlans.service; none: gone
    local f=${KS_VLANS_FILE:-/etc/kiwi-server/vlans} up=${KS_VLANS_BIN:-/usr/local/sbin/kiwi-vlans} old new line name
    local unit=${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-vlans.service
    new=$(ks_vlan_lines)
    old=$(grep -v '^#' "$f" 2>/dev/null || true)
    # what is no more, or changed: its interface goes (the address with it), before the new ones come
    while read -r line; do
        [[ -n $line ]] || continue
        if ! grep -qxF "$line" <<<"$new"; then
            name=${line##* }
            ip link del dev "$name" 2>/dev/null || true
        fi
    done <<<"$old"
    if [[ -z $new ]]; then
        if [[ -f $f ]]; then
            ks_say "tagged interfaces (VLANs): none any more"
            ks_disable kiwi-vlans.service
            rm -f "$f" "$up" "$unit"
        fi
        return 0
    fi
    # The two files whole, and only when they differ; the script only when one of them did, or an interface is not as
    # its line says. Until 0.9.86 every apply wrote both anew and ran the script
    local wrote=0 name addr there=1
    ks_write "$f" 0644 <<<"# kiwi-server: PARENT ID ADDRESS NAME (network.vlans in the fleet file)"$'\n'"$new"
    (( ! KS_WROTE )) || wrote=1
    ks_write "$up" 0755 <<<"${KS_VLANS_UP%$'\n'}"
    (( ! KS_WROTE )) || wrote=1
    while read -r _ _ addr name; do
        [[ -n ${name:-} ]] || continue
        if [[ -z $(ip -o link show dev "$name" up 2>/dev/null) ]] || ! ip -o -4 addr show dev "$name" 2>/dev/null | grep -F " $addr " >/dev/null; then there=0; fi
    done <<<"$new"
    if (( wrote || ! there )); then
        if "$up" "$f"; then
            ks_say "tagged interfaces (VLANs): $(awk '!/^#/ {printf "%s%s %s", sep, $4, $3; sep=", "}' "$f")"
        else
            ks_warn "a tagged interface did not come up (is the card there?): $(tr '\n' ' ' < "$f")"
        fi
    fi
    local after="" p
    for p in $(awk '!/^#/ {print $1}' "$f" | sort -u); do
        after+=" sys-subsystem-net-devices-$p.device"
    done
    ks_unit kiwi-vlans.service <<UNIT
[Unit]
Description=kiwi-server: this machine's tagged interfaces (VLANs)
DefaultDependencies=no
Wants=network-pre.target$after
After=network-pre.target$after
Before=network.target docker.service podman.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$up $f

[Install]
WantedBy=multi-user.target
UNIT
    ks_enable kiwi-vlans.service 2>/dev/null || true
}

# Router advertisements (kiwi-server docs/design/ipv6.md). Nobody signs one: whoever sends one on a
# machine's LAN becomes the router its IPv6 leaves through, and gives it an address. KS_STACK_RA, when
# the network says so: "none" (this machine takes no router's advertisement), or the MAC addresses of
# the routers whose advertisements count. Not set: nothing is loaded, every router's is taken as on
# any machine, and a table from before goes. That is the default on purpose: a machine whose master
# is reached over IPv6, or a master whose own IPv6 route comes by advertisement, loses that route when
# the router's lifetime ends, and the apply that would put it right comes through that very tunnel
# (the review of this rule). A list in which nothing is a MAC address loads nothing either.
# Neighbour discovery and everything else of IPv6 stay.
# Netavark and Docker can set all.forwarding as they create a dual-stack bridge. Linux
# then purges routes learnt from advertisements unless that interface has accept_ra=2.
# Look for the same flags as rt6_purge_dflt_routers (RTF_DEFAULT and RTF_ADDRCONF).
# A setting on "all" would not protect these interfaces. Never enable RA where it was off.
ks_keep_ra() {
    local conf=${KS_IPV6_SETTINGS:-/proc/sys/net/ipv6}/conf routes=${KS_IPV6_ROUTES:-/proc/net/ipv6_route}
    local dev flags ra file line error='' created=() ra_changed=() devices=()
    local dir=${KS_RA_SYSCTL_DIR:-/etc/sysctl.d} new=0
    [[ -d $conf && " ${KS_STACK_RA[*]:-} " != *" none "* ]] || return 0
    [[ -r $routes ]] || ks_die "The host's IPv6 routes could not be checked. The bridge cannot be started safely."
    while read -r _ _ _ _ _ _ _ _ flags dev; do
        [[ $flags =~ ^[[:xdigit:]]{8}$ ]] && (( 16#$flags & 0x00050000 )) || continue
        [[ $dev != all && $dev != default && $dev != lo && $dev =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] || continue
        ra=$conf/$dev/accept_ra
        [[ -r $ra && $(<"$ra") == 1 ]] || continue
        # A slash as the first separator preserves dots in VLAN names. Local overrides can follow this file.
        file=$dir/60-kiwi-stack-ra-$dev.conf
        line="net/ipv6/conf/$dev/accept_ra = 2"
        if [[ -e $file || -L $file ]]; then
            [[ -f $file && $(<"$file") == "$line" ]] || ks_die "The settings in $file differ. Check how $dev accepts router advertisements before starting the bridge."
        fi
        [[ " ${devices[*]} " == *" $dev "* ]] || devices+=("$dev")
    done < "$routes"
    [[ -d $dir ]] || new=1
    for dev in "${devices[@]}"; do
        file=$dir/60-kiwi-stack-ra-$dev.conf
        ra=$conf/$dev/accept_ra
        if [[ ! -e $file ]]; then
            created+=("$file")
            if ! ks_write "$file" 0644 <<<"net/ipv6/conf/$dev/accept_ra = 2"; then
                rm -f -- "$(ks_beside "$file")"
                error="The IPv6 setting for $dev could not be saved in $file."
                break
            fi
        fi
        ra_changed+=("$ra")
        if ! printf '2\n' > "$ra" || [[ $(<"$ra") != 2 ]]; then
            error="The host cannot keep its IPv6 route through $dev while forwarding. Check $ra before starting the bridge."
            break
        fi
    done
    if [[ -n $error ]]; then
        for ra in "${ra_changed[@]}"; do [[ $(<"$ra") == 1 ]] || echo 1 > "$ra" || ks_warn "Check $ra. Its old value could not be restored."; done
        for file in "${created[@]}"; do rm -f -- "$file"; done
        (( ! new )) || rmdir "$dir" 2>/dev/null || true
        ks_die "$error"
    fi
    for dev in "${devices[@]}"; do
        ks_say "The host will keep accepting router advertisements on $dev while forwarding IPv6. The setting is in $dir/60-kiwi-stack-ra-$dev.conf."
    done
}

# A first call to Docker can start the daemon and restore an installed bridge before Compose runs.
ks_docker_ra() {
    local file=${KS_STACK_DIR:-}/docker-compose.yml
    if [[ ${KS_STACK_RUNTIME:-} == docker && -f $file ]] && ks_network_ipv6 "$(ks_compose_networks)"; then ks_keep_ra; fi
}

ks_ra_macs() { # the MAC addresses KS_STACK_RA names, one a line; anything else but "none" is said and left out
    local m named=${KS_STACK_RA[*]:-}
    for m in $named; do
        m=${m,,}
        if [[ $m =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]]; then echo "$m"
        elif [[ $m != none ]]; then ks_warn "router advertisements: $m is not a MAC address, left out"; fi
    done
    return 0
}
ks_ra_nft() { # the nftables ruleset on stdout: replaces the table kiwi_ra in one transaction
    local macs=()
    mapfile -t macs < <(ks_ra_macs 2>/dev/null)
    printf '%s\n' 'table inet kiwi_ra' 'delete table inet kiwi_ra' 'table inet kiwi_ra {' '  chain input {' \
        '    type filter hook input priority -10; policy accept;'
    if (( ${#macs[@]} )); then
        printf '    icmpv6 type nd-router-advert ether saddr { %s } accept\n' "$(IFS=,; echo "${macs[*]}")"
    fi
    printf '%s\n' '    icmpv6 type nd-router-advert drop' '  }' '}'
}
ks_ra_loaded() { # NFT: the sum of the table kiwi_ra as the kernel has it now; 1: it has none
    local t
    t=$("$1" -s list table inet kiwi_ra 2>/dev/null) && [[ -n $t ]] && sha256sum <<<"$t"
}

ks_firewall_ra() { # the table kiwi_ra, kept across reboots by kiwi-ra.service; KS_STACK_RA not set: gone
    local f=${KS_RA_FILE:-/etc/kiwi-server/ra.nft} nft macs=() sum
    nft=$(command -v nft || true)
    mapfile -t macs < <(ks_ra_macs)
    if (( ! ${#macs[@]} )) && [[ " ${KS_STACK_RA[*]:-} " != *" none "* ]]; then
        if [[ -f $f ]]; then
            ks_say "router advertisements: taken from every router on its LAN again"
            [[ -n $nft ]] && "$nft" delete table inet kiwi_ra 2>/dev/null || true
            ks_disable kiwi-ra.service
            rm -f "$f" "$f.loaded" "${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-ra.service"
        fi
        return 0
    fi
    [[ -n $nft ]] || { ks_warn "no nft here: this machine takes every router advertisement on its LAN"; return 0; }
    install -d -m 0755 "$(dirname "$f")"
    ks_ra_nft > "$f.new"
    # (the same rule, and the kernel has it as it was loaded: nothing to do. A running machine keeps what it learnt
    # before the rule until that advertisement runs out; from its next start it learns nothing)
    if cmp -s "$f.new" "$f" && sum=$(ks_ra_loaded "$nft") && [[ $sum == "$(cat "$f.loaded" 2>/dev/null)" ]]; then
        rm -f "$f.new"
    else
        if ! "$nft" -c -f "$f.new"; then
            rm -f "$f.new"
            ks_warn "the rule for router advertisements does not load: left as it was"
            return 0
        fi
        rm -f "$f.loaded"
        ks_replace "$f.new" "$f"
        "$nft" -f "$f"
        if sum=$(ks_ra_loaded "$nft"); then printf '%s\n' "$sum" > "$f.loaded"; fi
        if (( ${#macs[@]} )); then ks_say "router advertisements: taken from ${macs[*]} only (nftables kiwi_ra)"
        else ks_say "router advertisements: none taken on this machine (nftables kiwi_ra)"; fi
    fi
    ks_unit kiwi-ra.service <<UNIT
[Unit]
Description=kiwi-server: whose router advertisements this machine takes
DefaultDependencies=no
After=nftables.service
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft -f $f

[Install]
WantedBy=multi-user.target
UNIT
    ks_enable kiwi-ra.service 2>/dev/null || true
}

ks_self_signed_cert() { # CERT KEY CN   — a stop-gap until real certificates exist
    local cert=$1 key=$2 cn=$3
    ks_say "no TLS certificate given — generating a self-signed one for $cn and *.$cn"
    install -d -m 0755 "$(dirname "$cert")"
    openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
        -keyout "$key" -out "$cert" -subj "/CN=$cn" \
        -addext "subjectAltName=DNS:$cn,DNS:*.$cn" >/dev/null 2>&1
    chmod 0600 "$key"
}

# ---- stacks: module roles ------------------------------------------------------------
# The generator renders the modules into a bundle (docker-compose.yml, per-module
# configs, host units) and embeds it as KS_FILES[stack/...] / KS_FILES[unit/...]
# with KS_STACK_* describing directories, ports, sysctls and kernel modules.
KS_STACK_ENV=/etc/kiwi-server/stack.env
KS_SYSTEMD_DIR=/etc/systemd/system

ks_stack_host_prep() {
    local m kv
    # The two files whole, and only when they differ (ks_write). Until 0.9.86 every apply wrote them anew, into the files
    # themselves: a power cut in that moment left one empty, and the machine came back without its kernel settings
    for m in "${KS_STACK_KMODS[@]}"; do
        modprobe "$m" 2>/dev/null || ks_warn "kernel module $m did not load"
        echo "$m" | ks_write "/etc/modules-load.d/kiwi-$m.conf" 0644
    done
    if [[ ${#KS_STACK_SYSCTL[@]} -gt 0 ]]; then
        printf '%s\n' "# kiwi-server stack" "${KS_STACK_SYSCTL[@]}" | ks_write /etc/sysctl.d/90-kiwi-stack.conf 0644
        for kv in "${KS_STACK_SYSCTL[@]}"; do sysctl -q -w "$kv" || true; done
    fi
    if [[ $KS_STACK_RUNTIME == podman && -n ${KS_STACK_DNS_IP:-} ]]; then
        # podman's own resolver (aardvark-dns) listens on the stack network's gateway,
        # port 53 — and a container publishing 53 on every address (Pi-hole) then fails
        # with "address already in use". containers.conf moves aardvark to another port;
        # podman redirects the containers' lookups there itself. Read at network start.
        install -d -m 0755 /etc/containers/containers.conf.d
        # New on a machine whose stack runs (the dns module was added later): podman's
        # resolver holds port 53 until its network has no container left, so the whole
        # stack stops once and starts again; restarting only what changed left Pi-hole
        # with "address already in use" (an Odroid that became the home's ad blocker).
        if [[ ! -f /etc/containers/containers.conf.d/50-kiwi-dns.conf ]] || ss -Hlunp 2>/dev/null | grep ':53 ' | grep aardvark-dns >/dev/null; then
            KS_STACK_FROM_THE_START=1
        fi
        printf '%s\n' '# kiwi-server stack: podman'"'"'s own DNS off port 53, so the dns module may publish it' \
            '[network]' 'dns_bind_port = 5533' | ks_write /etc/containers/containers.conf.d/50-kiwi-dns.conf 0644
    fi
    # systemd-networkd (Armbian, some Debian) removes routes and routing rules it did not
    # make whenever it sets a card up anew: the stack's route to the mesh and the gateway's
    # rule for LAN clients went with a new address or a link that came back, and stayed
    # away until the stack was restarted. They are the stack's: networkd leaves them be.
    # A machine installed over the VPN (kiwi-server's install.over_vpn) is applied through its one-time tunnel, whose
    # routing rule networkd's FIRST start took away (the mesh app starts it on Debian): so there the file is written
    # before networkd ever runs, and read at that start (lab, 26 Dec 2026: the apply lost the machine)
    # The file is whole or written anew (one setting of the two is not enough); a restart that failed is tried again by the
    # next apply (a mark in /run: after a reboot networkd starts with the file anyway)
    local nd=${KS_NETWORKD_CONF:-/etc/systemd/networkd.conf.d/50-kiwi-stack.conf} up=0 new=0 want
    local again=${KS_NETWORKD_AGAIN:-/run/kiwi-stack/networkd-restart}
    if systemctl is-active -q systemd-networkd 2>/dev/null; then up=1; fi
    if (( up )) || [[ -e ${KS_JOIN_CONF:-/etc/wireguard/kiwi-join.conf} || " ${KS_STACK_MODULES[*]:-} " == *" mesh "* ]]; then
        want=$(printf '%s\n' '# kiwi-server stack: the routes and rules of the stack are not networkd'"'"'s to remove' \
            '[Network]' 'ManageForeignRoutingPolicyRules=no' 'ManageForeignRoutes=no')
        if [[ "$(cat "$nd" 2>/dev/null)" != "$want" ]]; then
            printf '%s\n' "$want" | ks_write "$nd" 0644
            new=1
        fi
        # read at its start only (a reload reads the cards' files, not this one). A restart
        # keeps the addresses of running cards, so an apply from elsewhere survives it
        if (( up )) && { (( new )) || [[ -e $again ]]; }; then
            if systemctl restart systemd-networkd 2>/dev/null; then
                rm -f "$again"
                ks_say "systemd-networkd leaves the stack's routes and rules alone from now on"
            else
                install -d -m 0755 "${again%/*}" && : > "$again"
                ks_warn "systemd-networkd did not restart, so it may still remove the stack's routes and rules: the next apply tries again"
            fi
        elif (( new )); then
            ks_say "systemd-networkd leaves the stack's routes and rules alone from its first start on"
        fi
    fi
    ks_resolved_setup
}

KS_RESOLVED_OWN=/etc/systemd/resolved.conf.d/90-kiwi-stack.conf
ks_resolved_setup() {
    # Pi-hole wants port 53 on the host; systemd-resolved's stub listener (Fedora
    # CoreOS, uCore) sits on 127.0.0.53:53 and would block it. Debian's default
    # install has no systemd-resolved, so nothing happens there (until a machine asks
    # the network's DNS servers for its names: ks_names_resolved installs it, then runs this).
    local due=0
    if systemctl is-active -q systemd-resolved 2>/dev/null && { (( KS_STACK_NO_RESOLVED_STUB )) || [[ -n ${KS_STACK_DNS_IP:-} ]]; }; then
        # the stub listener on 127.0.0.53:53 would block the dns module's port 53; and the
        # host itself asks this stack's Pi-hole (a public resolver behind it while the stack is down),
        # so the fleet's names and the blocklist hold for the host, not only its containers
        local conf='[Resolve]'
        # not the Pi-hole here: set for good, the machine had nobody to ask at boot until the
        # stack was up (kiwi-stack sets it in /run while the stack runs)
        if (( KS_STACK_NO_RESOLVED_STUB )); then conf+=$'\nDNSStubListener=no'
        else conf+=$'\n# nothing set for good: see /run/systemd/resolved.conf.d'; fi
        ks_write "$KS_RESOLVED_OWN" 0644 <<<"$conf"      # (not through a pipe: KS_WROTE is this shell's)
        (( ! KS_WROTE )) || due=1
        if (( KS_STACK_NO_RESOLVED_STUB )); then
            case $(readlink "${KS_RESOLV_CONF:-/etc/resolv.conf}" 2>/dev/null || true) in
                /run/systemd/resolve/resolv.conf|../run/systemd/resolve/resolv.conf) ;;      # (the second: ks_names_resolved)
                *) ln -sf /run/systemd/resolve/resolv.conf "${KS_RESOLV_CONF:-/etc/resolv.conf}"; due=1 ;;
            esac
            # (its listener still there: it has not read the setting, an apply was cut off before its restart)
            if ss -Hlun 2>/dev/null | grep -E '(^|[[:space:]])127\.0\.0\.5[34](%[^:[:space:]]+)?:53[[:space:]]' >/dev/null; then due=1; fi
        fi
        # As it was, and read: left alone. Until 0.9.86 every apply restarted systemd-resolved, changed or not: what it
        # had learnt was gone, and a name asked in that moment had no answer
        (( due )) || return 0
        if [[ -n ${KS_STACK_DNS_IP:-} ]]; then
            ks_say "systemd-resolved: the host resolves through this stack's Pi-hole at $KS_STACK_DNS_IP while the stack runs (its own resolvers before and after); stub listener off"
        else
            ks_say "turning off systemd-resolved's stub listener (port 53 goes to the dns module)"
        fi
        systemctl restart systemd-resolved
    fi
}

# Only after the removed Pi-hole has released port 53 (on Docker this takes compose up).
ks_resolved_restore() {
    [[ -z ${KS_STACK_DNS_IP:-} && ${KS_STACK_NO_RESOLVED_STUB:-0} == 0 ]] || return 0
    rm -f /etc/containers/containers.conf.d/50-kiwi-dns.conf
    [[ -f $KS_RESOLVED_OWN || -f /run/systemd/resolved.conf.d/91-kiwi-stack-dns.conf ]] || return 0
    rm -f "$KS_RESOLVED_OWN" /run/systemd/resolved.conf.d/91-kiwi-stack-dns.conf
    if systemctl is-active -q systemd-resolved; then systemctl restart systemd-resolved; KS_STUB_BACK=1; fi
    ks_stub_back
}
# The host asks the stub listener again once it listens. A Pi-hole that moved to another machine holds port 53 until
# ks_stack_ready stops it: until then the file with the resolvers themselves stays, and it is looked at again after that.
KS_STUB_BACK=0
ks_stub_back() {
    (( KS_STUB_BACK )) || return 0
    [[ -e $KS_RESOLVED_STUB && $(readlink "$KS_RESOLV_CONF") == */run/systemd/resolve/resolv.conf ]] || return 0
    if ! ks_stub_listens; then
        ss -Hlun 2>/dev/null | grep -E ':53[[:space:]]' >/dev/null && return 0      # (somebody else has the port still)
        systemctl restart systemd-resolved
        ks_stub_listens || return 0
    fi
    ln -sf "$KS_RESOLVED_STUB" "$KS_RESOLV_CONF"
}
ks_stub_listens() { ss -Hlun 2>/dev/null | grep -E '(^|[[:space:]])127\.0\.0\.53(%[^:[:space:]]+)?:53[[:space:]]' >/dev/null; }

ks_stack_dir_is_data() { # DIR   — true when no rendered file lives under it
    local entry
    for entry in "${KS_STACK_FILES[@]}"; do
        [[ ${entry%:*} == "$1"/* ]] && return 1
    done
    return 0
}

KS_HOSTS_FILE=/etc/hosts
ks_stack_hosts() {
    # The fleet's names in /etc/hosts: the host resolves every node and service
    # without a Pi-hole (backups, certificate renewal, kiwi-stack itself). Its own
    # names point at itself. The block is replaced on every run.
    # A machine that asks the network's DNS servers for its names (KS_STACK_NAMES_ASK) has them set up in
    # systemd-resolved first, and its block holds the control node's names and its own. Where that cannot be set up,
    # the block it had stays: never a moment without the names (backlog 4, 18 Dec 2026).
    local begin='# >>> kiwi-server fleet names >>>' end='# <<< kiwi-server fleet names <<<' rest='' asked=0
    if [[ -n ${KS_STACK_NAMES_ASK:-} ]]; then
        if ks_names_ask; then
            asked=1
        elif grep -qxF "$begin" "$KS_HOSTS_FILE" 2>/dev/null; then
            ks_warn "the network's names: this machine could not be set up to ask its DNS servers, so /etc/hosts keeps the names it has (the next apply tries again)"
            return 0
        else
            ks_warn "the network's names: this machine could not be set up to ask its DNS servers; /etc/hosts has the control node's names and its own"
        fi
    fi
    [[ -f $KS_HOSTS_FILE ]] && rest=$(sed "/^${begin}\$/,/^${end}\$/d" "$KS_HOSTS_FILE")
    {
        printf '%s\n' "$rest"
        if [[ ${#KS_STACK_HOSTS[@]} -gt 0 ]]; then
            echo "$begin"
            printf '%s\n' "${KS_STACK_HOSTS[@]}"
            echo "$end"
        fi
    } | ks_write "$KS_HOSTS_FILE" 0644
    (( asked )) || ks_names_unask      # (after: the names are in the block again before the resolver lets them go)
}

# ---- the network's names, asked (kiwi-server's docs/design/names.md, "What a machine and a part ask") ----------------
# Once a machine's agent holds the network's zone, kiwi-server says whom it asks for the network's names
# (KS_STACK_NAMES_ASK, STACK_NAMES_ASK in stack.env): "DOMAIN PIHOLE GATEWAY [MASTER]...", '-' where it has none: its own
# Pi-hole, its site's gateway (the pair's moving address), the masters it reaches. systemd-resolved asks them, in that
# order, for the names under DOMAIN (Domains=~DOMAIN) and keeps an answer when none of them answers
# (StaleRetentionSec); the other names go as before. While the stack runs, a machine with its own Pi-hole asks it first
# for every name, then these, then the public resolvers (kiwi-stack's own_dns); in the file here it has the gateway only,
# which its LAN reaches before the stack is up. Debian and Armbian get systemd-resolved where it is missing.
KS_NAMES_CONF=/etc/systemd/resolved.conf.d/92-kiwi-names.conf
KS_NAMES_UPSTREAM=/usr/local/lib/kiwi-stack/names-upstream.sh
KS_NAMES_UPSTREAM_UNIT=kiwi-names-upstream.service
KS_RESOLV_CONF=/etc/resolv.conf
KS_RESOLVED_STUB=/run/systemd/resolve/stub-resolv.conf
KS_NSSWITCH=/etc/nsswitch.conf

# KS_STACK_NAMES_ASK for stack.env, where kiwi-stack's own_dns reads it; one with other characters is left out
ks_stack_names_ask() {
    local v=${KS_STACK_NAMES_ASK:-}
    if [[ $v =~ ^[A-Za-z0-9.:\ -]*$ ]]; then printf '%s' "$v"
    else ks_warn "KS_STACK_NAMES_ASK is not one kiwi-stack takes: left out (the names are asked as before)"; fi
}

ks_names_conf() { # ASK-LINE: the text of KS_NAMES_CONF; 1: not a line kiwi-stack takes
    local -a w=()
    local x servers=()
    read -r -a w <<<"$1" || true
    (( ${#w[@]} >= 3 )) && [[ ${w[0]} =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || return 1
    for x in "${w[@]:1}"; do [[ $x == - || $x =~ ^[0-9A-Fa-f]*[.:][0-9A-Fa-f.:]*$ ]] || return 1; done
    if [[ ${w[2]} != - ]]; then servers+=("${w[2]}"); fi
    if [[ ${w[1]} == - ]]; then servers+=("${w[@]:3}"); fi        # (with a Pi-hole of its own: own_dns names them)
    echo "# kiwi-stack: the names under ${w[0]} are asked of the network's DNS servers (kiwi-server's docs/design/names.md)"
    echo '[Resolve]'
    if (( ${#servers[@]} )); then echo "DNS=${servers[*]}"; fi
    echo "Domains=~${w[0]}"
    echo 'StaleRetentionSec=1d'
}

ks_names_in_path() { # programs here ask systemd-resolved: /etc/resolv.conf is its own, or names it, or NSS asks it
    local target link
    target=$(readlink -f "$KS_RESOLV_CONF" 2>/dev/null || true)
    link=$(readlink "$KS_RESOLV_CONF" 2>/dev/null || true)
    [[ $target == "$KS_RESOLVED_STUB" || $link == */run/systemd/resolve/stub-resolv.conf ]] && return 0
    grep -qsE '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.53([[:space:]]|$)' "$KS_RESOLV_CONF" && return 0
    grep -qsE '^[[:space:]]*hosts:.*[[:space:]]resolve([[:space:]]|$)' "$KS_NSSWITCH"
}

ks_names_upstream() { # SERVER...: the DNS servers /etc/resolv.conf named before systemd-resolved came, for the names
    # outside the network, where it learns none by itself (Debian with ifupdown and a fixed address). On the card of the
    # default route, which takes every name outside the network's domain (~.), again after each start of resolved
    local s
    (( $# )) || return 0
    for s in "$@"; do [[ $s =~ ^[0-9A-Fa-f]*[.:][0-9A-Fa-f.:]*$ ]] || return 0; done
    if resolvectl dns 2>/dev/null | grep -E '^Link [0-9]+ \([^)]*\):[[:space:]]*[0-9A-Fa-f]' >/dev/null; then return 0; fi
    {
        echo '#!/bin/sh'
        echo "# kiwi-stack: this machine's DNS servers from before systemd-resolved, for the names outside the network"
        cat <<'SH'
[ ! -f /run/systemd/resolved.conf.d/91-kiwi-stack-dns.conf ] || exit 0
i=$(ip -o route show default | awk '{print $5; exit}')
[ -n "$i" ] || exit 0
SH
        echo "resolvectl dns \"\$i\" $* && resolvectl domain \"\$i\" '~.' && resolvectl default-route \"\$i\" yes"
    } | ks_write "$KS_NAMES_UPSTREAM" 0755
    printf '%s\n' '[Unit]' "Description=kiwi-stack: this machine's DNS servers for the names outside the network" \
        'After=systemd-resolved.service network-online.target' 'Wants=network-online.target' 'PartOf=systemd-resolved.service' '' \
        '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' "ExecStart=$KS_NAMES_UPSTREAM" '' \
        '[Install]' 'WantedBy=systemd-resolved.service' | ks_write "$KS_SYSTEMD_DIR/$KS_NAMES_UPSTREAM_UNIT" 0644
    systemctl daemon-reload
    ks_enable "$KS_NAMES_UPSTREAM_UNIT" || true
    [[ ! -f /run/systemd/resolved.conf.d/91-kiwi-stack-dns.conf ]] || return 0
    local ifc
    ifc=$(ip -o route show default 2>/dev/null | awk '{print $5; exit}')      # (now, as the unit does at each start)
    if [[ -n $ifc ]] && resolvectl dns "$ifc" "$@" && resolvectl domain "$ifc" '~.' && resolvectl default-route "$ifc" yes; then
        ks_say "the names outside the network: asked of $* as before"
    else
        ks_warn "the names outside the network: $* could not be given to systemd-resolved yet (its unit does at the next start)"
    fi
    return 0
}

ks_names_resolved() { # systemd-resolved runs here, and programs ask it; installed on Debian and Armbian. 1: it does not
    local upstream=() installed=0 fresh=0
    if ! systemctl cat systemd-resolved.service >/dev/null 2>&1; then
        ks_is_debian || { ks_warn "the network's names: this machine has no systemd-resolved"; return 1; }
        mapfile -t upstream < <(awk '$1 == "nameserver" && $2 !~ /^127\./ && $2 != "::1" {print $2}' "$KS_RESOLV_CONF" 2>/dev/null)
        ks_say "the network's names: installing systemd-resolved, which asks the network's DNS servers for them"
        if ! { (( KS_APT_UPDATED )) || apt-get -o DPkg::Lock::Timeout=600 -q update; } \
                || ! apt-get -o DPkg::Lock::Timeout=600 -q -y --no-install-recommends install systemd-resolved libnss-resolve; then
            ks_warn "the network's names: systemd-resolved could not be installed"
            return 1
        fi
        KS_APT_UPDATED=1 installed=1
    fi
    systemctl is-active -q systemd-resolved 2>/dev/null || fresh=1
    ks_enable --now systemd-resolved || { ks_warn "the network's names: systemd-resolved does not start"; return 1; }
    if (( installed || fresh )); then
        ks_resolved_setup               # (a Pi-hole here: the stub listener off, as every apply has it)
    fi
    if (( installed )); then ks_names_upstream "${upstream[@]}"
    elif [[ -f $KS_NAMES_UPSTREAM ]] && ! grep -q '91-kiwi-stack-dns' "$KS_NAMES_UPSTREAM"; then
        sed '2i[ ! -f /run/systemd/resolved.conf.d/91-kiwi-stack-dns.conf ] || exit 0' "$KS_NAMES_UPSTREAM" | ks_write "$KS_NAMES_UPSTREAM" 0755
    fi
    if ks_is_debian && (( ${KS_STACK_NO_RESOLVED_STUB:-0} )) && ! ks_names_in_path; then
        ( ks_apt libnss-resolve ) || return 1       # (its ks_die ends this subshell alone: the names stay in /etc/hosts)
    fi
    if ! ks_names_in_path; then
        if (( ! ${KS_STACK_NO_RESOLVED_STUB:-0} )) && [[ -e $KS_RESOLVED_STUB ]] && ! grep -qs '^DNSStubListener=no' /etc/systemd/resolved.conf.d/*.conf; then
            ln -sf ../run/systemd/resolve/stub-resolv.conf "$KS_RESOLV_CONF"
        else
            ln -sf ../run/systemd/resolve/resolv.conf "$KS_RESOLV_CONF"
        fi
        ks_say "the network's names: /etc/resolv.conf is systemd-resolved's now"
    fi
    ks_names_in_path
}

ks_names_ask() { # systemd-resolved asks the servers of KS_STACK_NAMES_ASK for the network's names. 1: not set up (the
    # hosts file then stays as it is)
    local conf
    if ! conf=$(ks_names_conf "${KS_STACK_NAMES_ASK:-}"); then
        ks_warn "KS_STACK_NAMES_ASK is not one kiwi-stack takes: ${KS_STACK_NAMES_ASK:-}"
        return 1
    fi
    ks_names_resolved || return 1
    if [[ -f $KS_NAMES_CONF && $(< "$KS_NAMES_CONF") == "$conf" ]]; then return 0; fi
    local old=''
    if [[ -f $KS_NAMES_CONF ]]; then old=$(cat "$KS_NAMES_CONF") || return 1; fi
    ks_write "$KS_NAMES_CONF" 0644 <<<"$conf" || return 1
    if ! systemctl restart systemd-resolved || ! systemctl is-active -q systemd-resolved; then
        if [[ -n $old ]]; then ks_write "$KS_NAMES_CONF" 0644 <<<"$old" || return 1
        else rm -f "$KS_NAMES_CONF"; fi
        systemctl restart systemd-resolved 2>/dev/null || true
        ks_warn "the network's names: systemd-resolved did not take them"
        return 1
    fi
    local -a w=() who=()
    local x
    read -r -a w <<<"$KS_STACK_NAMES_ASK" || true
    for x in "${w[@]:1}"; do [[ $x == - ]] || who+=("$x"); done
    ks_say "the network's names: systemd-resolved asks ${who[*]} for the names under ${w[0]}"
}

ks_names_unask() { # a machine that no longer asks: the network's names are in its hosts file again, resolved's setting goes
    [[ -f $KS_NAMES_CONF ]] || return 0
    rm -f "$KS_NAMES_CONF"
    systemctl try-restart systemd-resolved 2>/dev/null || true
    ks_say "the network's names: in /etc/hosts again, no longer asked of the network's DNS servers"
}

ks_cache_addresses() { # APT [only]: last known addresses, before this machine has its VPN
    local at
    [[ -z $1 ]] || echo "# cache $1"
    for at in "${KS_ROLE_CACHE_AT[@]}"; do
        [[ ${2:-} != only || $at == "$1 "* ]] || continue
        [[ ! $at =~ ^cache\.[A-Za-z0-9.-]+\ [0-9.]+$ ]] || echo "# cache $at"
    done
}
ks_local_cache() {
    # What the cache node on this LAN keeps is asked there first (kiwi-server's cache module,
    # docs/design/local-first.md): podman's registry mirrors, which fall back to the registry
    # by themselves, and apt's proxy through a script that says DIRECT when the cache is away.
    # Every mirror stands in KS_MIRRORS_FULL; the file podman reads is made of it by `kiwi-stack cache-near`, which leaves a
    # cache out that is not on this machine's LAN now (ks_cache_near, and before every update).
    local conf=/etc/containers/registries.conf.d/50-kiwi-mirrors.conf reg m
    local sigs=/etc/containers/registries.d/50-kiwi-mirrors.yaml apt=''
    if [[ ${KS_ROLE_APT_PROXY:-} =~ ^http://(cache\.[A-Za-z0-9.-]+): ]]; then apt=${BASH_REMATCH[1]}; fi
    if [[ $KS_STACK_RUNTIME == podman ]] && declare -p KS_ROLE_REGISTRY_MIRRORS >/dev/null 2>&1 \
       && (( ${#KS_ROLE_REGISTRY_MIRRORS[@]} )); then
        install -d -m 0755 /etc/containers/registries.conf.d
        {
            # (several mirrors of one registry, space-separated, asked in that order: the LAN's cache, then the network's
            # copy of the image elsewhere; the registry itself last)
            echo "# kiwi-server: the cache on this LAN first, then a copy elsewhere, the registry itself when none answers"
            ks_cache_addresses "$apt"
            while IFS= read -r reg; do
                printf '\n[[registry]]\nprefix = "%s"\nlocation = "%s"\n' "$reg" "$reg"
                for m in ${KS_ROLE_REGISTRY_MIRRORS[$reg]}; do
                    printf '\n[[registry.mirror]]\nlocation = "%s"\n' "$m"
                done
            done < <(printf '%s\n' "${!KS_ROLE_REGISTRY_MIRRORS[@]}" | sort)
        } | ks_write "$KS_MIRRORS_FULL" 0644
        # A signed image (the system's own, checked at every update) is checked where it is
        # fetched: without this the cache counts as a place without signatures, the check
        # fails and the registry itself is never asked.
        {
            echo "# kiwi-server: signatures are read at the LAN's cache too"
            echo "docker:"
            while IFS= read -r reg; do
                printf '  %s:\n    use-sigstore-attachments: true\n' "$reg"
            done < <(for reg in "${KS_ROLE_REGISTRY_MIRRORS[@]}"; do for m in $reg; do printf '%s\n' "${m%%/*}"; done; done | sort -u)
        } | ks_write "$sigs" 0644
        if systemctl is-failed --quiet rpm-ostreed-automatic.service 2>/dev/null; then
            systemctl reset-failed rpm-ostreed-automatic.service     # it failed on the cache; the timer asks again
        fi
        ks_say "images come from a mirror first (${!KS_ROLE_REGISTRY_MIRRORS[*]})"
    else
        rm -f "$conf" "$sigs"
        if [[ $KS_STACK_RUNTIME == docker ]] && declare -p KS_ROLE_REGISTRY_MIRRORS >/dev/null 2>&1 && (( ${#KS_ROLE_REGISTRY_MIRRORS[@]} )); then
            # Docker asks a mirror for the same repository name. Dropping a prefix would ask for a different image.
            {
                echo "# docker"
                ks_cache_addresses "$apt"
                for reg in "${!KS_ROLE_REGISTRY_MIRRORS[@]}"; do
                    [[ $reg == docker.io ]] || { ks_warn "Docker only mirrors docker.io. Skipping $reg."; continue; }
                    for m in ${KS_ROLE_REGISTRY_MIRRORS[$reg]}; do
                        m=${m#https://}; m=${m%/}
                        if [[ $m =~ ^[A-Za-z0-9.-]+(:[0-9]+)?$ ]]; then echo "# docker.io $m"
                        else ks_warn "Docker cannot use $m. Give the docker.io mirror an HTTPS address without a path."; fi
                    done
                done
            } | ks_write "$KS_MIRRORS_FULL" 0644
        elif [[ -n $apt ]]; then ks_cache_addresses "$apt" only | ks_write "$KS_MIRRORS_FULL" 0644
        else rm -f "$KS_MIRRORS_FULL"; fi
    fi
    # the system's own updates come through it too: where it is now is looked at before each of them
    local unit drop
    for unit in rpm-ostreed-automatic apt-daily apt-daily-upgrade; do
        drop=$KS_UNIT_DIR/$unit.service.d/60-kiwi-cache.conf
        if [[ " ${KS_ROLE_REGISTRY_MIRRORS[*]:-} " == *" cache."* || ( -n $apt && $unit == apt-* ) ||
              ( $KS_STACK_RUNTIME == docker && " ${KS_ROLE_REGISTRY_MIRRORS[*]:-} " == *" https://cache."* ) ]]; then
            printf '# kiwi-stack: is the cache on this LAN there now?\n[Service]\nExecStartPre=-/usr/local/bin/kiwi-stack cache-near\n' | ks_write "$drop" 0644
        elif [[ -f $drop ]]; then rm -f "$drop"; KS_RELOAD_DUE=1; fi
    done
    ks_apt_proxy
}
KS_UNIT_DIR=/etc/systemd/system
KS_MIRRORS_FULL=/etc/kiwi-server/mirrors.conf
declare -p KS_ROLE_CACHE_AT >/dev/null 2>&1 || KS_ROLE_CACHE_AT=()
ks_cache_near() { # (once this run's kiwi-stack is there)
    /usr/local/bin/kiwi-stack cache-near || ks_warn "whether the cache is on this LAN could not be looked at"
}

ks_apt_proxy() {
    # Also before the first apt of a run (ks_base): a script from an older release sent every
    # source to the cache, and the run that would have replaced it stopped at its own apt.
    local aptconf=/etc/apt/apt.conf.d/30kiwi-proxy detect=/usr/local/bin/kiwi-apt-proxy at
    if ks_is_debian && [[ ${KS_ROLE_APT_PROXY:-} == http://*:* ]]; then
        at=${KS_ROLE_APT_PROXY#http://}; at=${at%%/*}
        {
            echo '#!/bin/sh'
            echo "# kiwi-server: apt asks this for every http source, with its address. Debian's own sources go"
            echo "# through the LAN's package cache while it answers. Any other (Armbian's, a vendor's) goes direct:"
            echo "# the cache keeps Debian only and refuses the rest, which stopped every install on an Armbian board."
            # shellcheck disable=SC2016
            printf '%s\n' 'case "$1" in' '    http://deb.debian.org/*|http://security.debian.org/*) ;;' '    *) echo DIRECT; exit 0 ;;' 'esac'
            # (named: at the LAN address where `kiwi-stack cache-near` found it last; none: direct)
            if [[ ${at%:*} == cache.* ]]; then
                printf 'at=$(awk -v n="%s" '"'"'$1 == n && $3 == "near" { print $2; exit }'"'"' /var/lib/kiwi-stack/cache-near 2>/dev/null)\n' "${at%:*}"
            else printf 'at=%s\n' "${at%:*}"; fi
            printf 'if [ -n "$at" ] && timeout 2 bash -c "</dev/tcp/$at/%s" 2>/dev/null; then echo "http://$at:%s"; else echo DIRECT; fi\n' "${at##*:}" "${at##*:}"
        } | ks_write "$detect" 0755
        printf 'Acquire::http::Proxy-Auto-Detect "%s";\n' "$detect" | ks_write "$aptconf" 0644
        [[ ${1:-} == quiet ]] || ks_say "packages come through the LAN's cache first ($KS_ROLE_APT_PROXY)"
    else
        rm -f "$aptconf" "$detect"
    fi
}

ks_stack_drop_units() { # [WHAT THE LAST APPLY INSTALLED]: without it stack.env says that
    # A host unit the last apply installed and this one does not (a module or a
    # setting such as dns.mullvad_socks turned off) is stopped and removed:
    # kiwi-stack no longer knows it, so nothing else would ever stop it.
    local old=${1:-} unit u keep cmd
    (( ! $# )) && [[ -f $KS_STACK_ENV ]] && old=$(sed -n 's/^STACK_UNITS="\(.*\)"$/\1/p' "$KS_STACK_ENV")
    for unit in $old; do
        [[ $unit =~ ^[A-Za-z0-9@._-]+\.(service|timer|path|socket)$ ]] || continue
        keep=0
        for u in "${KS_STACK_UNITS[@]}"; do [[ $u == "$unit" ]] && keep=1; done
        (( keep )) && continue
        ks_say "removing the host unit $unit — no module installs it any more"
        if systemctl is-active -q "$unit" 2>/dev/null; then
            systemctl disable --now "$unit" 2>/dev/null || true
        else
            # stopped with the stack before (kiwi-stack stop, a move to another runtime), when it was to come back: what it
            # does once it goes for good, it does now
            systemctl disable --now "$unit" 2>/dev/null || true
            while read -r cmd; do bash -c "$cmd" </dev/null >/dev/null 2>&1 || true; done \
                < <(sed -n 's/^ExecStopPost=-\{0,1\}//p' "$KS_SYSTEMD_DIR/$unit" 2>/dev/null)
        fi
        # what it leaves on the machine at every stop goes now, when it leaves for good (`Gone=` in its [X-Kiwi] section)
        while read -r cmd; do bash -c "$cmd" </dev/null >/dev/null 2>&1 || true; done \
            < <(sed -n 's/^Gone=//p' "$KS_SYSTEMD_DIR/$unit" 2>/dev/null)
        rm -f "${KS_SYSTEMD_DIR:?}/$unit"
        KS_RELOAD_DUE=1
    done
    ks_reload 2>/dev/null || true
}

ks_stack_drop_files() { # DIR [WHAT THE LAST APPLY RENDERED THERE]: without it stack.env says that
    # A file the last apply rendered and this one does not (its module left the stack) goes
    # as well: a backup script left behind still looked like a backup to `kiwi-server status`.
    # Data is never rendered, so nothing a container wrote is touched.
    local dd=$1 old=${2:-} old_dir=$1 rel entry keep
    if (( $# < 2 )); then
        old_dir=''
        [[ -f $KS_STACK_ENV ]] || return 0
        old=$(sed -n 's/^STACK_FILES="\(.*\)"$/\1/p' "$KS_STACK_ENV")
        old_dir=$(ks_env_read STACK_DIR)
    fi
    [[ $old_dir == "$dd" ]] || return 0
    for rel in $old; do
        [[ $rel =~ ^[A-Za-z0-9@._/-]+$ && $rel != *..* && $rel != /* ]] || continue
        keep=0
        for entry in "${KS_STACK_FILES[@]}"; do [[ ${entry%:*} == "$rel" ]] && keep=1; done
        (( keep )) && continue
        [[ -f $dd/$rel ]] || continue
        ks_say "removing $rel — no module renders it any more"
        rm -f "${dd:?}/$rel"
    done
}

ks_stack_file() { # PATH:MODE, one of KS_STACK_FILES, from the bundle to its place
    local rel=${1%:*} mode=${1##*:}
    if ks_wg_config "$rel"; then ks_wg_put "$rel" "$mode"; else ks_file "stack/$rel" "$KS_STACK_DIR/$rel" "$mode" root:root; fi
}
ks_quadlets_drop() { # a stack on docker has no quadlets: those with our mark go
    local q
    for q in "$KS_QUADLET_DIR"/*.container "$KS_QUADLET_DIR"/*.network "$KS_SYSTEMD_DIR/kiwi-stack.target"; do
        [[ ${KS_CHANGE:-} == podman && ${q##*/} == kiwi-stack.target && -f $q ]] || grep -qsF '# kiwi-server stack' "$q" || continue
        rm -f -- "$q"; KS_RELOAD_DUE=1
    done
}
ks_stack_drop_old() { # DIR: what the last apply brought and this one does not. The units first: one may run a script at its stop
    ks_stack_drop_units
    ks_stack_drop_files "$1"
}

# KS_TIMES=1 (kiwi-server apply with KIWI_APPLY_TIMES=1): after each step of the role, how long it
# took, for steps of half a second and more. A step's name only, never a value: this is how to see
# where an apply's time goes, since a trace is not allowed here.
KS_T_LAST=
ks_took() { # LABEL: the time since the last call
    [[ ${KS_TIMES:-0} == 1 ]] || return 0
    local now=${EPOCHREALTIME/,/.} d
    d=$(awk -v a="${KS_T_LAST:-$now}" -v b="$now" 'BEGIN { printf "%.1f", b - a }')
    KS_T_LAST=$now
    case $d in 0.[0-4]) ;; *) echo "[times] $d s  $1" ;; esac
    return 0
}

# The log of this script, for root only; and never a trace into it. What follows goes into the
# log, and the script carries the stack's files (keys, passwords) in its variables: under
# `bash -x` every one of them would be written there (27 Nov 2026: a timing trace on papaya put
# 35,000 lines into a log every user of the machine could read).
KS_LOG_KEEP=${KS_LOG_KEEP:-5000}      # lines of the log kept from the runs before, once it passes 5 MB
ks_log_open() {
    case $- in *x*) set +x; echo "kiwi-server: no trace of this script (it carries the stack's secrets): switched off" >&2 ;; esac
    (umask 077; : >> "$KS_LOG")
    chmod 0600 "$KS_LOG"
    # it grew with every apply, for ever (the research of 13 Dec 2026; a RAM master keeps it in memory): its last lines
    local size
    size=$(stat -c %s "$KS_LOG" 2>/dev/null || echo 0)
    if (( size > 5 * 1024 * 1024 )); then
        # (root's alone from the first byte: written under umask 077, then in its place)
        if (umask 077; tail -n "$KS_LOG_KEEP" "$KS_LOG" > "$KS_LOG.tmp"); then
            ks_replace "$KS_LOG.tmp" "$KS_LOG" 2>/dev/null || rm -f "$KS_LOG.tmp"
        fi
    fi
}

# ---- what an apply changed, so a running stack restarts only that (problem 55) ------------
KS_QUADLET_DIR=${KS_QUADLET_DIR:-/etc/containers/systemd}
declare -gA KS_BEFORE=() KS_BEFORE_NAMELESS=() KS_BEFORE_NAMES=() KS_BEFORE_IMAGELESS=() KS_BEFORE_PARTS=()
KS_CHANGED=()
KS_NAMES_ONLY=()        # quadlets that changed in nothing but the names they give their container
KS_IMAGE_ONLY=()        # quadlets that changed in nothing but the name of their image (and those names)
KS_IMAGES_MOVED=()      # of those, the services that restart after all (ks_stack_images_now)
declare -gA KS_BEFORE_UNIT=()       # a working quadlet to put back when its new image does not come
KS_IMAGES_WAITING=()                # services that cannot restart yet, even in the update window
KS_LIVE_CHANGED=()      # files that changed and that their part reads again by itself (KS_STACK_LIVE)
KS_TLS_CHANGED=()       # the reverse proxy's certificates, keys and configuration that changed: a reload takes them (ks_proxy_file)
KS_NAMES_FAILED=()

# A quadlet without the names it gives its container (its AddHost lines). A new site on the machine
# changes these lines in every container's quadlet and nothing else: no reason to restart them all
# (27 Nov 2026: adding a vault to a machine restarted the eleven containers of its Nextcloud).
# Nor for its [Install] lines (the last section: who starts it at boot): a warm standby's container has none, and after a
# switchover the apply restarted all seven of Nextcloud's, the app away a second time (18 Dec 2026).
ks_nameless() { sed -e '/^AddHost=/d' -e '/^\[Install\]$/,$d' -e '/^$/d' -- "$1" | sha256sum; }
# And without the name of its image. One image has several names (a tag for the major version, one for each release, a
# digest). A control node's quadlet named …:2 after it updated itself and …:2.415.0 after every other apply, the same image,
# and restarted each time: its page was away for a second, and the log of the job that ran was gone (22 Dec 2026). Whether
# the new name is the image the container runs is known once the images are here (ks_stack_images_now).
ks_imageless() { sed -e '/^Image=/d' -e '/^AddHost=/d' -e '/^\[Install\]$/,$d' -e '/^$/d' -- "$1" | sha256sum; }
ks_quadlet_path() { # NAME: where the stack's quadlet list entry lies (its target is a plain unit)
    case $1 in *.target) echo "${KS_SYSTEMD_DIR:-/etc/systemd/system}/$1" ;; *) echo "$KS_QUADLET_DIR/$1" ;; esac
}
ks_names_of() { sed -n 's/^AddHost=\([^:]*\):.*$/\1/p' -- "$1" | tr '\n' ' '; }

ks_compose_networks() { # docker: the networks the compose file on this machine makes
    [[ ${KS_STACK_RUNTIME:-} == docker && -f $KS_STACK_DIR/docker-compose.yml ]] || return 0
    awk '/^[^ #]/ {on = /^networks:/} on' "$KS_STACK_DIR/docker-compose.yml"
}

# The files can already be in place after an interrupted apply. Compose and Quadlet can both
# keep the old bridge. Only ask about the stack's named bridge when the renderer requests IPv6.
ks_network_ipv6() {
    local enabled=$'\n(    enable_ipv6:[[:blank:]]*|IPv6=)(true|yes|1)([[:space:]]|$)|\nSubnet=[0-9a-fA-F]*:'
    [[ $'\n'$1 =~ $enabled ]]
}
# The renderer writes one address per line. Keep the rest of each line and file as written.
# This is also the comparison for a bridge whose IPv6 setting already agrees with the runtime.
ks_network_v4() {
    awk -v compare="${1:-0}" '
        /^\[/ {section=$0}
        compare && section == "[Network]" && /^IPv6=(false|no|0)/ {next}
        section == "[Network]" && (/^IPv6=(true|yes|1)/ || /^(Subnet|Gateway|IPRange)=[[:xdigit:]]*:/) {next}
        section == "[Container]" {
            if (/^IP6=/) next
            if (/^Sysctl=/ && /net\.ipv6\./) {
                gsub(/[[:blank:]]+["\047]?net\.ipv6\.[^[:blank:]]+/, "")
                if (sub(/^Sysctl=["\047]?net\.ipv6\.[^[:blank:]]+[[:blank:]]*/, "Sysctl=") && $0 == "Sysctl=") next
            }
            if (/^Network=/) {
                sub(/:ip6=[^,]*,/, ":")
                sub(/[:,]ip6=[^,]*/, "")
            }
        }
        /^[^ #]/ {top=$1; part=""}
        /^  [^ #]/ {part=""}
        /^    [^ #]/ && $1 != "-" {part=$1}
        top == "services:" && part == "networks:" && /^        ipv6_address:/ {next}
        top == "services:" && part == "sysctls:" && /^ +(- +)?["\047]?net\.ipv6\./ {next}
        top == "networks:" {
            if (compare && /^    enable_ipv6:[[:blank:]]+(false|no|0)/) next
            if (/^    enable_ipv6:[[:blank:]]+(true|yes|1)/) next
            if (part == "driver_opts:" && /^      com\.docker\.network\.enable_ipv6:/) sub(/true/, "false")
            if (part == "ipam:" && /^ +(- +)?(subnet|gateway|ip_range): +["\047]?[[:xdigit:]]*:/) next
        }
        {print}
    '
}
ks_bridge_changed() { # NAME BEFORE AFTER CHANGED NOTE: the file changed or a previous apply left the old bridge
    local name=$1 before=$2 after=$3 changed=$4 want=false live field whole
    if ks_network_ipv6 "$after"; then want=true; fi
    if [[ $KS_STACK_RUNTIME == podman ]]; then field=IPv6Enabled; else field=EnableIPv6; fi
    if [[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] &&
       live=$("$KS_STACK_RUNTIME" network inspect --format "{{.$field}}" "$name" 2>/dev/null) &&
       [[ $live == true || $live == false ]]; then
        [[ $live == "$want" ]] || return 0
        if (( changed )) && { [[ $want == false ]] || ! ks_network_ipv6 "$before"; } &&
           [[ $(ks_network_v4 1 <<<"$before") == "$(ks_network_v4 1 <<<"$after")" ]]; then
            # A change withdrawn before the window must not take down a bridge that already matches.
            # Keep unrelated pending work, including any individual restarts.
            whole=$(ks_pending_whole)
            if [[ -s $whole && $(head -n1 "$whole") == "$5" ]]; then rm -f "$whole" || ks_die "The obsolete network change in $whole could not be cleared."; fi
            return 1
        fi
    fi
    (( changed ))
}
ks_compose_changed() {
    local before=${KS_BEFORE_NETWORKS:-} after name changed=0
    KS_COMPOSE_IPV6=0
    [[ ${KS_STACK_RUNTIME:-} == docker ]] || return 1
    if (( $# )); then after=$1; else after=$(ks_compose_networks); fi
    if [[ -n $before && $before != "$after" ]]; then changed=1; fi
    if ks_network_ipv6 "$after" || ks_network_ipv6 "$before"; then
        KS_COMPOSE_IPV6=1
        # kiwi-modules gives the shared bridge an explicit name. Compose's project prefix does not apply.
        local dual=$after
        ks_network_ipv6 "$after" || dual=$before
        name=$(awk '
            function flush() {if (enabled && name && !found) {print name; found=1}}
            /^  [^ #]/ {flush(); name=""; enabled=0}
            /^    name:/ {name=$2}
            /^    enable_ipv6:[[:blank:]]+(true|yes|1)([[:space:]]|$)/ {enabled=1}
            END {flush()}
        ' <<<"$dual" | tr -d "\"'")
        KS_COMPOSE_BRIDGE=$name
        ks_bridge_changed "$name" "$before" "$after" "$changed" docker
    else (( changed )); fi
}

ks_stack_remember() {   # the files and quadlets as they are before the apply writes them
    local entry rel q
    KS_BEFORE=()
    for entry in "${KS_STACK_FILES[@]}"; do
        rel=${entry%:*}
        [[ -f $KS_STACK_DIR/$rel ]] && KS_BEFORE[$KS_STACK_DIR/$rel]=$(sha256sum < "$KS_STACK_DIR/$rel")
    done
    for q in "${KS_STACK_UNITS[@]}"; do      # the stack's own units (a part's script that runs on the machine)
        [[ -f ${KS_SYSTEMD_DIR:-/etc/systemd/system}/$q ]] && KS_BEFORE[${KS_SYSTEMD_DIR:-/etc/systemd/system}/$q]=$(sha256sum < "${KS_SYSTEMD_DIR:-/etc/systemd/system}/$q")
    done
    KS_BEFORE_NETWORKS=$(ks_compose_networks)
    KS_BEFORE_PARTS=()
    if [[ ${KS_STACK_RUNTIME:-} == docker ]]; then
        for q in "${KS_STACK_SERVICES[@]}"; do KS_BEFORE_PARTS[$q]=$(ks_app_unit here docker "$KS_STACK_DIR" "$q"); done
    fi
    KS_BEFORE_NAMELESS=(); KS_BEFORE_NAMES=(); KS_BEFORE_IMAGELESS=(); KS_BEFORE_UNIT=()
    local p
    for q in "${KS_STACK_QUADLETS[@]}"; do
        p=$(ks_quadlet_path "$q")
        [[ -f $p ]] || continue
        KS_BEFORE[$p]=$(sha256sum < "$p")
        if [[ $q == *.container ]]; then
            KS_BEFORE_UNIT[$p]=$(base64 -w0 < "$p")
            KS_BEFORE_NAMELESS[$p]=$(ks_nameless "$p")
            KS_BEFORE_NAMES[$p]=$(ks_names_of "$p")
            KS_BEFORE_IMAGELESS[$p]=$(ks_imageless "$p")
        fi
    done
    return 0
}

# A file its part reads again by itself while it runs (a module's `live` output: the DNS names in
# dnsmasq's hostsdir): its change is no reason to restart the container that mounts it. Until
# 0.9.46 a new or removed site restarted Pi-hole on every DNS machine of the network.
ks_live() { # PATH: one of KS_STACK_LIVE (relative to the stack folder)
    local r
    for r in "${KS_STACK_LIVE[@]:-}"; do
        [[ -n $r && $1 == "$KS_STACK_DIR/$r" ]] && return 0
    done
    return 1
}

# The reverse proxy's TLS certificate chains and private keys (kiwi-modules' reverse-proxy writes them as
# PREFIX-nginx/*.pem): nginx takes a new one with a reload, at once, and nothing restarts. They are written
# in place (ks_put). Until 0.9.51 a changed certificate restarted nginx, and a machine of kiwi-server's
# engine held that restart for its update window: the certificates a CA rotation issued again were served
# only after the window, or after Now on each machine's page (lab, 9 Dec 2026).
ks_tls_file() { # PATH
    [[ -n ${KS_STACK_PREFIX:-} && -n ${KS_STACK_DIR:-} && $1 == *.pem && ${1%/*} == "$KS_STACK_DIR/$KS_STACK_PREFIX-nginx" ]]
}

# And its configuration, PREFIX-nginx/nginx.conf, the same way. A control page got a new name, the nginx.conf that knows it was
# written and the restart held for the update window: until then the running nginx answered nobody under that name, no
# machine's report came through, and an update with two masters stopped at the first (22 Dec 2026, 2.416.0).
# What the running nginx was started with is kept until it took the new one (conf-before): one it refuses goes back to that,
# and an apply that ends in between leaves the reload to the next
ks_proxy_conf() { # PATH
    [[ -n ${KS_STACK_PREFIX:-} && -n ${KS_STACK_DIR:-} && $1 == "$KS_STACK_DIR/$KS_STACK_PREFIX-nginx/nginx.conf" ]]
}
ks_proxy_file() { ks_tls_file "$1" || ks_proxy_conf "$1"; }
ks_conf_before() { echo "${KS_CONF_BEFORE:-${KS_PENDING%/*}/nginx.conf-before}"; }
ks_conf_keep() { # PATH: as it is now, before the new one is written; one an earlier apply kept is what nginx still runs
    local keep; keep=$(ks_conf_before)
    [[ ! -e $keep ]] || return 0
    install -d -m 0755 "${keep%/*}"
    local from=$1; [[ ! -f $1.whole ]] || from=$1.whole      # (its last write was cut off)
    install -m 0600 -- "$from" "$keep.tmp" && ks_replace "$keep.tmp" "$keep"
}
ks_stack_compare() {    # KS_CHANGED: every file or quadlet that is new or different now
    local entry p q
    KS_CHANGED=(); KS_LIVE_CHANGED=(); KS_TLS_CHANGED=()
    for entry in "${KS_STACK_FILES[@]}"; do
        p=$KS_STACK_DIR/${entry%:*}
        [[ -f $p && ${KS_BEFORE[$p]:-} == "$(sha256sum < "$p")" ]] && continue
        if [[ -f $p ]] && ks_live "$p"; then KS_LIVE_CHANGED+=("$p")
        # (one that was there before: a new one is a new mount, and its container restarts for that)
        elif [[ -f $p && -n ${KS_BEFORE[$p]:-} ]] && ks_proxy_file "$p"; then KS_TLS_CHANGED+=("$p")
        else KS_CHANGED+=("$p"); fi
    done
    for q in "${KS_STACK_UNITS[@]}"; do
        p=${KS_SYSTEMD_DIR:-/etc/systemd/system}/$q
        [[ -f $p && ${KS_BEFORE[$p]:-} == "$(sha256sum < "$p")" ]] || KS_CHANGED+=("$p")
    done
    KS_NAMES_ONLY=(); KS_IMAGE_ONLY=()
    for q in "${KS_STACK_QUADLETS[@]}"; do
        p=$(ks_quadlet_path "$q")       # (until 0.9.37 the target was looked for among the quadlets: "changed" at every apply)
        [[ -f $p && ${KS_BEFORE[$p]:-} == "$(sha256sum < "$p")" ]] && continue
        if [[ -f $p && -n ${KS_BEFORE_NAMELESS[$p]:-} && ${KS_BEFORE_NAMELESS[$p]} == "$(ks_nameless "$p")" ]]; then
            KS_NAMES_ONLY+=("$p")       # the same container with other names: they reach it while it runs
        elif [[ -f $p && -n ${KS_BEFORE_IMAGELESS[$p]:-} && ${KS_BEFORE_IMAGELESS[$p]} == "$(ks_imageless "$p")" ]]; then
            KS_IMAGE_ONLY+=("$p")       # the same container, its image under another name: restarts only for another image
            [[ ${KS_BEFORE_NAMES[$p]:-} == "$(ks_names_of "$p")" ]] || KS_NAMES_ONLY+=("$p")
        else
            KS_CHANGED+=("$p")
        fi
    done
    return 0
}

ks_unit_fine() { # UNIT: it runs, its timer does (it rests between its runs), or its last run ended well
    systemctl is-active -q "$1" 2>/dev/null && return 0
    [[ $1 == *.service ]] || return 1
    if [[ " ${KS_STACK_UNITS[*]} " == *" ${1%.service}.timer "* ]]; then
        systemctl is-active -q "${1%.service}.timer" 2>/dev/null; return
    fi
    local r
    r=$(systemctl show -p Result -p ExecMainStatus -p ExecMainExitTimestampMonotonic "$1" 2>/dev/null | tr '\n' ' ')
    [[ $r == *"Result=success "* && $r == *"ExecMainStatus=0 "* && $r != *"ExecMainExitTimestampMonotonic=0 "* ]]
}

# The host-side files of the stack that changed in this apply: the units' own files, and what lies
# beside the parts' scripts (kiwi/, without the containers' env files and the CA).
ks_host_changes() {
    local f
    for f in "${KS_CHANGED[@]}"; do
        case $f in
            "${KS_SYSTEMD_DIR:-/etc/systemd/system}"/*) echo "$f" ;;
            "$KS_STACK_DIR"/kiwi/env/*|"$KS_STACK_DIR"/kiwi/ca/*) ;;
            "$KS_STACK_DIR"/kiwi/*) echo "$f" ;;
        esac
    done
    return 0
}

ks_unit_claims() { # UNIT FILE: is the changed FILE this unit's? Its own file; or a file under kiwi/ whose
    # name begins like a script the unit runs or reads (cloud-accounts.sh: cloud-accounts.env too,
    # and what lies in a folder of the script's name)
    local unit=$1 f=$2 dir=${KS_SYSTEMD_DIR:-/etc/systemd/system} p stem
    [[ $f == "$dir/$unit" ]] && return 0
    [[ -f $dir/$unit ]] || return 1
    while read -r p; do
        stem=${p##*/}; stem=${stem%.*}
        [[ -n $stem && ${f%/*} == "${p%/*}" && ${f##*/} == "$stem"* ]] && return 0
        [[ -n $stem && $f == "${p%/*}/$stem/"* ]] && return 0      # and what lies in a folder of that name (backup/)
    # (a unit that names no such file is no error: under the role's error trap and pipefail a bare
    # grep here stopped the subshell with "the role stopped … in ks_unit_claims", 0.9.38)
    done < <({ grep -o "$KS_STACK_DIR/kiwi/[^ ;\"']*" "$dir/$unit" 2>/dev/null || true; } | sort -u)
    return 1
}

# The stack's units (a part's own script on the machine: a gateway's routes, shared folders, a
# sign-in set-up) start again when the stack started from nothing, when a unit is not fine, and when
# a file of theirs changed: the unit itself, a script it runs, a file beside it of the same name.
# A changed file under kiwi/ that no unit claims starts them all, to be sure; so does an apply
# that ended before its units ran. Everything else leaves them as they run: until 0.9.37 every
# full apply restarted them all (17 of 70 seconds on a machine with a gateway and three sign-in
# set-ups, the gateway's routes gone for a moment, a backup started), and 0.9.37 still did for
# any change in the stack.
KS_UNITS_ALL=0 KS_UNITS_CHANGES=()
ks_units_look() { # 1: all of them. What changed on the machine's side, for ks_unit_due
    local unit f claimed
    KS_UNITS_ALL=${1:-0}
    mapfile -t KS_UNITS_CHANGES < <(ks_host_changes)
    if (( ${KS_UNITS_WERE_PENDING:-0} == 1 )); then KS_UNITS_ALL=1; fi
    for f in "${KS_UNITS_CHANGES[@]}"; do
        claimed=0
        for unit in "${KS_STACK_UNITS[@]}"; do
            if ks_unit_claims "$unit" "$f"; then claimed=1; break; fi
        done
        if (( ! claimed )); then KS_UNITS_ALL=1; fi
    done
}
ks_unit_before() { grep -Eq '^Before=(.* )?kiwi-stack\.service( |$)' "${KS_SYSTEMD_DIR:-/etc/systemd/system}/$1" 2>/dev/null; }     # UNIT
ks_unit_due() { # UNIT: it has to start now
    local f
    (( ! KS_UNITS_ALL )) || return 0
    # (held for the update window by an earlier apply, which did start those that come before the containers)
    if (( ${KS_UNITS_WERE_PENDING:-0} == 2 )) && ! ks_unit_before "$1"; then return 0; fi
    for f in "${KS_UNITS_CHANGES[@]}"; do
        if ks_unit_claims "$1" "$f"; then return 0; fi
    done
    ! ks_unit_fine "$1"
}
# Those that say Before=kiwi-stack.service (an app's way through the VPN, the machine's WireGuard) start before any container
# is started or made anew, as they do when the machine starts. Until 0.9.88 every unit started after the containers were up
# and healthy: an app that may go out through the VPN only ran before its rule was there, and went out past the VPN.
# One that does not start is said here, and the apply goes on: a container that must not run without it asks for it itself
KS_UNITS_STARTED=()
ks_stack_units_before() {
    local unit
    KS_UNITS_STARTED=()
    ks_units_look 0
    for unit in "${KS_STACK_UNITS[@]}"; do
        ks_unit_before "$unit" || continue
        ks_enable "$unit" 2>/dev/null || true
        ks_unit_due "$unit" || continue
        if systemctl restart "$unit"; then KS_UNITS_STARTED+=("$unit"); else ks_warn "$unit did not start — journalctl -u $unit"; fi
    done
    return 0
}
# After the containers. While restarts are held, a part's own script waits with its container (`kiwi-stack held` runs them
# after it), and the note says that they wait: the next apply must not take this one for one that was cut off. It did, and
# restarted the machine's WireGuard at every apply until the window, also when nothing had changed
ks_stack_units_after() { # 1: the stack was started from nothing
    if (( ! ${KS_HELD:-0} )); then ks_stack_units_start "$1"; return 0; fi
    local note; note=$(ks_pending_units)
    [[ -e $note ]] || return 0
    echo held > "$note.tmp" && ks_replace "$note.tmp" "$note"
}
ks_stack_units_start() { # 1: the stack was started from nothing
    local unit left=0
    ks_units_look "${1:-0}"
    for unit in "${KS_STACK_UNITS[@]}"; do
        ks_enable "$unit" 2>/dev/null || true   # a service its timer owns has no [Install]
        if ! ks_unit_due "$unit"; then left=$((left + 1)); continue; fi
        # (started before the containers in this apply already; a stack from nothing may have made its network anew since)
        if (( ! ${1:-0} )) && [[ " ${KS_UNITS_STARTED[*]} " == *" $unit "* ]]; then continue; fi
        if [[ $unit == *.service && " ${KS_STACK_UNITS[*]} " == *" ${unit%.service}.timer "* ]]; then
            # a timer's service: run it now, but not on the apply's critical path (it may fetch from the Internet)
            systemctl restart --no-block "$unit" || ks_warn "$unit did not start — journalctl -u $unit"
        else
            systemctl restart "$unit" || ks_warn "$unit did not start — journalctl -u $unit"
        fi
        ks_took "unit $unit"
    done
    rm -f "$(ks_pending_units)"
    if (( left )); then ks_say "$left of the stack's units left as they run: nothing of theirs changed"; fi
    return 0
}

ks_stack_names_live() {     # QUADLET: its running container takes the names the quadlet has now. 1: it could not
    local q=$1 svc hp tmp rc
    svc=$(basename "$q" .container)
    systemctl is-active -q "$svc.service" 2>/dev/null || return 0      # not running: its start brings them
    hp=$(podman inspect -f '{{.HostsPath}}' "$svc" 2>/dev/null) || return 1
    [[ -n $hp && -f $hp ]] || return 1
    tmp=$(mktemp) || return 1
    # Podman mounts this file into the container as /etc/hosts: written in place (the same inode),
    # it is there at once. The names it had and has go out, the ones it has now come in.
    { awk -v drop="${KS_BEFORE_NAMES[$q]:-} $(ks_names_of "$q")" '
          BEGIN { n = split(drop, a, " "); for (i = 1; i <= n; i++) d[a[i]] = 1 }
          { for (i = 2; i <= NF; i++) if ($i in d) next; print }' "$hp"
      sed -n 's/^AddHost=\([^:]*\):\(.*\)$/\2\t\1/p' -- "$q"
    } > "$tmp" && cat "$tmp" > "$hp"
    rc=$?; rm -f "$tmp"; return $rc
}

ks_stack_names_now() {      # the names reach the running containers; KS_NAMES_FAILED: the ones that need a restart after all
    local q n=0
    KS_NAMES_FAILED=()
    for q in "${KS_NAMES_ONLY[@]}"; do
        [[ " ${KS_IMAGES_WAITING[*]} " != *" $(basename "$q" .container) "* ]] || continue
        if ks_stack_names_live "$q"; then n=$((n + 1)); else KS_NAMES_FAILED+=("$(basename "$q" .container)"); fi
    done
    (( n )) && ks_say "$n container(s) took the machine's new names without a restart"
    rm -f "$(ks_pending_names)"
    return 0
}

# SERVICE IMAGE: its unit runs, and its container was made from the image this name points at on the machine now
ks_stack_runs_image() {
    local has want
    [[ $KS_STACK_RUNTIME == podman && -n $2 ]] || return 1
    systemctl is-active -q "$1.service" 2>/dev/null || return 1
    has=$(podman container inspect -f '{{.Image}}' "$1" 2>/dev/null) || return 1
    want=$(podman image inspect -f '{{.Id}}' "$2" 2>/dev/null) || return 1
    has=${has#sha256:}; want=${want#sha256:}
    [[ -n $has && $has == "$want" ]]
}

# The containers whose quadlet changed in nothing but the name of its image (KS_IMAGE_ONLY, and those an earlier run noted
# and did not get to), after the pull: one that runs the image the new name points at is left as it runs. Its unit is
# written and read already, so its next start and the next update go by the new name (kiwi-stack update asks by the
# unit's name, not the container's). Another image, or a container that does not run: KS_IMAGES_MOVED, and it restarts
# as for any other change. One whose image did not come is among KS_KEPT (ks_pull_waits).
# With auto_update off the apply is how images change: it pulled the newer ones under the names they had (ks_stack_pull),
# and that changes no quadlet. A container that runs an earlier image than its name stands for now is one of
# KS_IMAGES_MOVED too. Until 0.9.87 it went on with the earlier one until something else restarted it, at any hour. A
# change that came from the control node (KS_HOLD_RESTARTS) waits for the update window with it (ks_stack_hold).
ks_stack_images_now() { # DUE...   (the services that restart anyway: not judged)
    local svc q img quiet=() noted=() newer=() missing=0
    KS_IMAGES_MOVED=()
    mapfile -t noted < <({ cat -- "$(ks_pending_images)" 2>/dev/null || true
                         for q in "${KS_IMAGE_ONLY[@]}"; do basename "$q" .container; done; } | sort -u)
    if [[ -s ${KS_PENDING%/*}/pull-pending || -n ${KS_RETRIED:-} ]]; then
        for svc in "${KS_STACK_SERVICES[@]}"; do
            img=$(ks_app_unit here podman "$KS_STACK_DIR" "$svc" | ks_unit_image) || continue
            if ks_retry_image "$img" && [[ " ${noted[*]} " != *" $svc "* ]]; then noted+=("$svc"); fi
        done
    fi
    # (with auto_update off an apply is how images change: a container whose name stands for a newer one by now restarts too,
    # but not one of an app that waits for its backup)
    [[ $KS_STACK_RUNTIME != podman || ${KS_STACK_AUTO_UPDATE:-registry} == registry ]] || for svc in "${KS_STACK_SERVICES[@]}"; do
        [[ " ${noted[*]} ${KS_KEPT[*]} $* " != *" $svc "* ]] && systemctl is-active -q "$svc.service" 2>/dev/null || continue
        img=$(sed -n 's/^Image=//p' "$KS_QUADLET_DIR/$svc.container" 2>/dev/null | head -n 1) || true
        if [[ -n $(ks_image_id podman "$img") ]] && ! ks_stack_runs_image "$svc" "$img"; then newer+=("$svc"); fi
    done
    (( ! ${#newer[@]} )) || ks_say "a newer image under the name they had (auto_update is off, so this apply brings it): ${newer[*]}"
    KS_IMAGES_MOVED+=("${newer[@]}")
    for svc in "${noted[@]}"; do
        [[ -n $svc && " ${KS_STACK_SERVICES[*]} " == *" $svc "* && " $* ${KS_KEPT[*]} " != *" $svc "* ]] || continue
        img=$(ks_app_unit here podman "$KS_STACK_DIR" "$svc" | ks_unit_image)
        if ks_stack_runs_image "$svc" "$img"; then quiet+=("$svc")
        elif [[ -n $img ]] && ! ks_image_here "$img"; then
            # A pending name alone says nothing about whether the image is here now.
            KS_PULL_RESULT[$img]=failed; KS_PULL_MISSING+=("$img"); missing=1
        else KS_IMAGES_MOVED+=("$svc"); fi
    done
    (( ! missing )) || ks_pull_waits
    # (kept until they have restarted, with the others that are due)
    if (( ${#KS_IMAGES_MOVED[@]} )); then
        { cat -- "$KS_PENDING" 2>/dev/null || true; printf '%s\n' "${KS_IMAGES_MOVED[@]}"; } | sort -u > "$KS_PENDING.tmp" \
            && ks_replace "$KS_PENDING.tmp" "$KS_PENDING"
    fi
    # held needs to know which ones still wait, also after the working quadlet went back.
    if (( ${#KS_IMAGES_WAITING[@]} )); then
        printf '%s\n' "${KS_IMAGES_WAITING[@]}" > "$(ks_pending_images).tmp" && ks_replace "$(ks_pending_images).tmp" "$(ks_pending_images)"
    else rm -f "$(ks_pending_images)"; fi
    (( ! ${#quiet[@]} )) || ks_say "left as they run, their image has another name and is the same: ${quiet[*]}"
    return 0
}

# What changed and has not restarted yet, kept across a failed apply: the files of a run that
# ended before its restarts (an image that did not pull) are the same at the next run, which
# then saw nothing to restart and left the old container serving the old settings.
KS_PENDING=${KS_PENDING:-/etc/kiwi-server/restart-pending}
# beside it: the names not handed over yet, and that the stack's units still have to run
ks_pending_names() { echo "${KS_PENDING_NAMES:-${KS_PENDING%/*}/names-pending}"; }
ks_pending_units() { echo "${KS_PENDING_UNITS:-${KS_PENDING%/*}/units-pending}"; }
ks_pending_reloads() { echo "${KS_PENDING_RELOADS:-${KS_PENDING%/*}/reload-pending}"; }
ks_pending_whole() { echo "${KS_PENDING_WHOLE:-${KS_PENDING%/*}/whole-pending}"; }
ks_pending_images() { echo "${KS_PENDING_IMAGES:-${KS_PENDING%/*}/images-pending}"; }
ks_stack_note_pending() {
    local svc q all=()
    install -d -m 0755 "$(dirname "$KS_PENDING")"
    # names an earlier run wrote into the quadlets and did not get to hand to the running
    # containers (it ended before): those containers restart now, the sure way
    if [[ -f $(ks_pending_names) ]]; then cat -- "$(ks_pending_names)" >> "$KS_PENDING"; rm -f "$(ks_pending_names)"; fi
    if (( ${#KS_NAMES_ONLY[@]} )); then
        for q in "${KS_NAMES_ONLY[@]}"; do basename "$q" .container; done > "$(ks_pending_names)"
    fi
    # the containers whose quadlet names its image otherwise now: judged once the images are here (ks_stack_images_now), at
    # this apply or, when it ends before, at the next
    if (( ${#KS_IMAGE_ONLY[@]} )); then
        { cat -- "$(ks_pending_images)" 2>/dev/null || true; for q in "${KS_IMAGE_ONLY[@]}"; do basename "$q" .container; done; } \
            | sort -u > "$(ks_pending_images).tmp" && ks_replace "$(ks_pending_images).tmp" "$(ks_pending_images)"
    fi
    if [[ ${KS_TIMES:-0} == 1 ]] && (( ${#KS_CHANGED[@]} + ${#KS_NAMES_ONLY[@]} + ${#KS_IMAGE_ONLY[@]} + ${#KS_LIVE_CHANGED[@]} + ${#KS_TLS_CHANGED[@]} )); then    # with the times: what changed, by name
        echo "[times] changed: ${KS_CHANGED[*]##*/}${KS_NAMES_ONLY[*]:+; names only: ${KS_NAMES_ONLY[*]##*/}}${KS_IMAGE_ONLY[*]:+; image name only: ${KS_IMAGE_ONLY[*]##*/}}${KS_LIVE_CHANGED[*]:+; read again while running: ${KS_LIVE_CHANGED[*]##*/}}${KS_TLS_CHANGED[*]:+; reloaded: ${KS_TLS_CHANGED[*]##*/}}"
    fi
    # the proxies that reload for their new certificates, at this apply or, when it ends before, at the next
    local reloads=()
    mapfile -t reloads < <(ks_stack_reload_due)
    if (( ${#reloads[@]} )); then
        printf '%s\n' "${reloads[@]}" > "$(ks_pending_reloads).tmp" && ks_replace "$(ks_pending_reloads).tmp" "$(ks_pending_reloads)"
    fi
    # something of the stack changed: its units (a part's setup that runs on the machine) have to
    # run again, at this apply or, when it ends before, at the next
    KS_UNITS_WERE_PENDING=0
    if [[ -e $(ks_pending_units) ]]; then      # an earlier apply ended before its units ran (1), or they wait for the window (2)
        KS_UNITS_WERE_PENDING=1; [[ $(cat -- "$(ks_pending_units)") != held ]] || KS_UNITS_WERE_PENDING=2
    fi
    if [[ -n $(ks_host_changes) ]]; then
        install -d -m 0755 "$(dirname "$(ks_pending_units)")"; : > "$(ks_pending_units)"
    fi
    # docker: `compose up` leaves a network that is there as it is, whatever its subnet is in the file now. A changed one is
    # made anew by a start of the whole stack, at this apply or, when it ends before, at the next
    if (( ! ${KS_COMPOSE_IPV6:-0} )) && ks_compose_changed; then : > "$(ks_pending_whole)"; fi
    mapfile -t all < <(ks_stack_restart_due)
    all+=("${KS_KEPT_DUE[@]}")
    if (( ${#all[@]} )); then
        printf '%s\n' "${all[@]}" > "$KS_PENDING.tmp" && ks_replace "$KS_PENDING.tmp" "$KS_PENDING"
    fi
    return 0
}
# KS_HOLD_RESTARTS=1 (kiwi-server's engine, for a change that came to this machine by itself and that no
# person made to its own settings): what must restart waits for the machine's update window. Its files are
# written and what is new runs; the services named stay in $KS_PENDING, and `kiwi-stack held` restarts them
# (the agent runs it in the window, or at once when a person says so). True when they are held.
ks_stack_hold() { # SERVICE...
    [[ ${KS_HOLD_RESTARTS:-0} == 1 ]] && (( $# )) || return 1
    if ! { printf '%s\n' "$@" "${KS_KEPT_DUE[@]}" | sort -u > "$KS_PENDING.tmp" && ks_replace "$KS_PENDING.tmp" "$KS_PENDING"; }; then
        ks_die "The restarts could not be saved in $KS_PENDING. Check the disk and apply again."
    fi
    KS_HELD=1
    if [[ ${KS_STACK_RUNTIME:-} == docker ]]; then
        ks_say "These services will wait for the update window: $*. Run kiwi-stack held to apply the changes now."
        return 0
    fi
    ks_say "held for the update window: $* (kiwi-stack held restarts them now)"
    ks_held_past_vpn "$@"
    return 0
}
# An app that is to go out through the VPN only from now on runs as it was until its restart (podman): said.
# Its unit asks for the rule of its new address before it starts; asked here for the address it has now
ks_held_past_vpn() { # SERVICE...
    local svc ask ip past=()
    for svc; do
        ask=$(sed -n 's/^ExecStartPre=\(.*through-vpn\.sh has\) [0-9.]*$/\1/p' "$KS_QUADLET_DIR/$svc.container" 2>/dev/null | head -n 1) || true
        [[ -n $ask ]] || continue
        for ip in $(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$svc" 2>/dev/null); do
            # shellcheck disable=SC2086   # a command line, as systemd splits it
            $ask "$ip" >/dev/null 2>&1 </dev/null || { past+=("$svc"); break; }
        done
    done
    (( ! ${#past[@]} )) || ks_warn "${past[*]}: not through the VPN before the restart in the update window (kiwi-stack held: now)"
    return 0
}
# A master's VPN server restarted on its own (above, after `kiwi-stack up`): its stack network is torn
# down with it (the proxy and DNS live in its network namespace) and made anew, and the host's route of the
# mesh into it goes too. kiwi-stack sets it at start, up and update only, so the master could reach no
# machine of the mesh (its own reports to the control node failed) until the next start (lab, 8 Dec 2026:
# three hours on gate after an apply). Set again here.
ks_mesh_route_again() {
    [[ $KS_STACK_RUNTIME == podman && -n ${KS_STACK_MESH_SUBNET:-} && -n ${KS_STACK_MESH_VIA:-} ]] || return 0
    ip route replace "$KS_STACK_MESH_SUBNET" via "$KS_STACK_MESH_VIA" 2>/dev/null || true
    return 0
}
ks_stack_restart_due() {        # what changed now, and what an earlier run did not get to
    # (no file is the usual case: under the role's ERR trap and pipefail nothing here may fail). Only
    # what is still in the stack: a part taken off the machine since (its unit is gone) cannot restart,
    # and kept in the list it failed every apply after, which kept the whole list (8 Dec 2026, lab: a
    # VPN client replaced by the mesh part, the proxy restarted at every apply)
    local due svc
    due=$(ks_stack_changed_services; if [[ -f $KS_PENDING ]]; then cat -- "$KS_PENDING"; fi)
    [[ -n $due ]] || return 0
    while IFS= read -r svc; do
        # (of an app that waits for its backup: what an earlier apply left due stays due, ks_stack_restarted)
        if [[ -n $svc && " ${KS_STACK_SERVICES[*]} " == *" $svc "* && " ${KS_KEPT[*]} " != *" $svc "* ]]; then echo "$svc"; fi
    done < <(printf '%s\n' "$due" | sort -u)
    return 0
}

ks_docker_changed_services() {  # docker: the containers that mount or read a file that changed
    # (another setting, image or port is compose's: it makes that container anew. One that lives in
    # another's network is named for its own part of the file too: compose's hash of it cannot be asked for beforehand
    # (ks_docker_made_anew), and a master's names lead away before its Pi-hole goes)
    local svc src p hit files
    for svc in "${KS_STACK_SERVICES[@]}"; do
        files=("${KS_CHANGED[@]}")      # (the proxy's certificates and configuration: the proxy reloads, ks_stack_tls_reload)
        [[ $svc == "${KS_STACK_PREFIX:-}-nginx" ]] || files+=("${KS_TLS_CHANGED[@]}")
        hit=0 p=$(ks_app_unit here docker "$KS_STACK_DIR" "$svc")
        if [[ -n ${KS_BEFORE_PARTS[$svc]:-} && $p != "${KS_BEFORE_PARTS[$svc]}" ]] &&
           { [[ ${KS_HOLD_RESTARTS:-0} == 1 ]] || grep -Eq "^    network_mode: [\"']?service:" <<<"$p"; }; then hit=1; fi
        while IFS= read -r src; do
            [[ -n $src ]] || continue
            [[ $src == /* ]] || src=$KS_STACK_DIR/${src#./}
            for p in "${files[@]}"; do
                [[ $p == "$src" || $p == "$src"/* ]] && { hit=1; break 2; }
            done
        done < <(
            docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' "$svc" 2>/dev/null || true
            # Compose reads these files before creating the container. Docker never sees their paths.
            [[ $p != *"    env_file:"* ]] || awk '
                /^    [^ -]/ { env = /^    env_file:/ }
                env && (/^    env_file:/ || /^ +- /) {
                    sub(/^    env_file: *|^ +- +/, ""); sub(/^\[/, ""); sub(/\]$/, "")
                    n = split($0, paths, /, */)
                    for (i = 1; i <= n; i++) { gsub(/^["\047]|["\047]$/, "", paths[i]); print paths[i] }
                }' <<<"$p"
        )
        (( ! hit )) || echo "$svc"
    done
    return 0
}

ks_stack_restarted() {      # nothing is due any more, but what an earlier apply left due of an app that waits for its backup
    if (( ${#KS_KEPT_DUE[@]} )); then printf '%s\n' "${KS_KEPT_DUE[@]}" > "$KS_PENDING.tmp" && ks_replace "$KS_PENDING.tmp" "$KS_PENDING"
    else rm -f "$KS_PENDING"; fi
}

ks_stack_changed_services() {   # the containers whose quadlet, or a file they mount or read, changed
    if [[ ${KS_STACK_RUNTIME:-} == docker ]]; then ks_docker_changed_services; return 0; fi
    local svc q line src p hit files
    for svc in "${KS_STACK_SERVICES[@]}"; do
        q=$KS_QUADLET_DIR/$svc.container
        hit=0
        # the proxy's certificates: the proxy reloads (ks_stack_tls_reload); another container that mounts them
        # (Kanidm serves its sign-in with them) reads them at its start, and restarts as before
        files=("${KS_CHANGED[@]}")
        [[ $svc == "${KS_STACK_PREFIX:-}-nginx" ]] || files+=("${KS_TLS_CHANGED[@]}")
        for p in "${KS_CHANGED[@]}"; do
            [[ $p == "$q" ]] && { hit=1; break; }
        done
        if (( ! hit )) && [[ -f $q ]]; then
            while IFS= read -r line; do
                case $line in
                    Volume=/*)          src=${line#Volume=}; src=${src%%:*} ;;
                    EnvironmentFile=/*) src=${line#EnvironmentFile=} ;;
                    *)                  continue ;;
                esac
                for p in "${files[@]}"; do
                    [[ $p == "$src" || $p == "$src"/* ]] && { hit=1; break 2; }
                done
            done < "$q"
        fi
        (( hit )) && echo "$svc"
    done
    return 0
}

ks_stack_reload_due() {     # the proxy, when it mounts a file of KS_TLS_CHANGED, or an earlier run did not get to it
    local svc=${KS_STACK_PREFIX:-}-nginx src p
    {
        if [[ " ${KS_STACK_SERVICES[*]} " == *" $svc "* ]]; then
            if [[ -e $(ks_conf_before) ]]; then echo "$svc"; fi
            while IFS= read -r src; do
                for p in "${KS_TLS_CHANGED[@]}"; do
                    [[ $p == "$src" || $p == "$src"/* ]] && { echo "$svc"; break 2; }
                done
            done < <(ks_proxy_mounts "$svc")
        fi
        if [[ -f $(ks_pending_reloads) ]]; then
            while IFS= read -r svc; do
                if [[ -n $svc && " ${KS_STACK_SERVICES[*]} " == *" $svc "* ]]; then echo "$svc"; fi
            done < "$(ks_pending_reloads)"
        fi
    } | sort -u
    return 0
}
ks_proxy_mounts() { # SERVICE: the files and folders of the machine it mounts
    if [[ ${KS_STACK_RUNTIME:-} == docker ]]; then
        docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' "$1" 2>/dev/null || true
    else
        sed -n 's|^Volume=\(/[^:]*\).*|\1|p' "$KS_QUADLET_DIR/$1.container" 2>/dev/null || true
    fi
}
ks_proxy_runs() {
    if [[ ${KS_STACK_RUNTIME:-} == docker ]]; then [[ $(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null) == true ]]
    else systemctl is-active -q "$1.service" 2>/dev/null; fi
}
# The PIDs of nginx's workers, but those that only finish their connections (another title)
ks_proxy_workers() { # SERVICE
    # shellcheck disable=SC2016      # (for the container's shell)
    "${KS_STACK_RUNTIME:-podman}" exec "$1" sh -c 'for p in /proc/[0-9]*; do
        [ "$(tr -d "\\0" < "$p/cmdline" 2>/dev/null)" != "nginx: worker process" ] || echo "${p#/proc/}"; done' 2>/dev/null || true
}
ks_proxy_take() { # SERVICE: nginx checks its files and reloads. Not: KS_PROXY_SAID, its own words; 1 refused, 2 not taken
    # `nginx -s reload` only sends the signal. What the check cannot see (a limit zone of the same name with another key, a
    # port in use) the running nginx finds then, and goes on with what it had: only a reload it took brings new workers.
    local rt=${KS_STACK_RUNTIME:-podman} old new since n=$(( ${KS_PROXY_WAIT:-10} * 5 ))
    old=$(ks_proxy_workers "$1") since=$(date +%s)
    if KS_PROXY_SAID=$("$rt" exec "$1" nginx -t 2>&1) && KS_PROXY_SAID=$("$rt" exec "$1" nginx -s reload 2>&1); then
        while (( n-- )); do
            new=$(ks_proxy_workers "$1")
            if [[ -n $new ]] && grep -qvxF -f <(echo "${old:-none}") <<<"$new"; then return 0; fi
            sleep 0.2
        done
        KS_PROXY_SAID=$("$rt" logs --since "$since" "$1" 2>&1 | grep -F '[emerg]' | grep -v 'still could not bind' | tail -n 1) || true
        return 2
    fi
    if [[ $KS_PROXY_SAID == *"[emerg]"* ]]; then KS_PROXY_SAID=$(grep -F '[emerg]' <<<"$KS_PROXY_SAID" | tail -n 1); fi      # (without its warnings)
    return 1
}
# Its words name a port, and the configuration it runs with does not listen there: something else has it, and a restart would
# leave no proxy. (Its own port at another address gives the same words, and there only a restart frees it.)
ks_port_taken() { # PATH: that configuration
    local port; port=$(sed -n 's/.*bind() to [^ ]*:\([0-9]*\) failed.*/\1/p' <<<"$KS_PROXY_SAID")
    [[ -n $port ]] && ! grep -Eq "^[^#]*listen +([^;]*:)?${port}[ ;]" "$1"
}
ks_proxy_restart() { if [[ ${KS_STACK_RUNTIME:-} == docker ]]; then ks_docker_restart "$1"; else systemctl restart "$1.service"; fi; }

# The proxies of ks_stack_reload_due take their new certificates and their new configuration: nginx checks them and
# reloads (its workers finish their connections; nothing restarts, whatever else of it waits for the update
# window). One restarted just now read them at its start.
# A configuration it refuses: the one it runs with goes back in its place (a restart with the new one would leave no proxy
# at all), nginx's words are said, and the apply ends as not up. Unless the proxy waits for a restart anyway, held for the
# window: that one brings what the new configuration may need (a new mount), so both wait for it, as before.
# The same for a new port that something else has. A certificate it refuses, or other files its check takes and the running
# nginx does not: it restarts instead, or, while restarts are held (KS_HOLD_RESTARTS), waits for the window. False
# when something is left for later: the caller keeps $KS_PENDING then.
KS_PROXY_REFUSED=''
ks_stack_tls_reload() { # RESTARTED...   (the services this apply restarted)
    local svc due=() left=0 held=0 keep=0 rc why what conf before
    KS_PROXY_REFUSED=''
    before=$(ks_conf_before) conf=$KS_STACK_DIR/${KS_STACK_PREFIX:-}-nginx/nginx.conf
    [[ ${KS_HOLD_RESTARTS:-0} == 1 ]] && held=1
    mapfile -t due < <(ks_stack_reload_due)
    for svc in "${due[@]}"; do
        if (( ! held )) && [[ " $* " == *" $svc "* ]]; then continue; fi
        ks_proxy_runs "$svc" || continue      # not running: it reads them when it starts
        what="its new TLS certificate"
        if [[ -e $before ]]; then
            what="its new configuration"
            [[ " ${KS_TLS_CHANGED[*]} " != *".pem "* ]] || what+=" and its new TLS certificate"
        fi
        rc=0; ks_proxy_take "$svc" || rc=$?
        if (( ! rc )); then
            ks_say "$svc took $what with a reload, without a restart"; continue
        fi
        if [[ -e $before && " $* " != *" $svc "* ]] && { (( rc == 1 )) || ks_port_taken "$before"; }; then
            ks_warn "$svc refused its new configuration and goes on with the one it had: ${KS_PROXY_SAID:-nginx did not say why}"
            KS_PROXY_REFUSED=$svc
            cp -- "$before" "$conf.tmp"
            ks_in_place "$conf.tmp" "$conf" "$(stat -c %a -- "$conf")" "$(stat -c %U:%G -- "$conf")"
            what="its new TLS certificate"
            rc=0; ks_proxy_take "$svc" || rc=$?
            if (( ! rc )); then
                [[ " ${KS_TLS_CHANGED[*]} " != *".pem "* ]] || ks_say "$svc took $what with a reload, without a restart"
                continue
            fi
        fi
        why=''; if (( rc == 2 )) && [[ -n $KS_PROXY_SAID ]]; then why=" ($KS_PROXY_SAID)"; fi
        if [[ " ${KS_IMAGES_WAITING[*]} " == *" $svc "* ]]; then
            ks_warn "$svc did not reload $what$why: the restart waits for its image"
            keep=1
        elif (( held )); then
            ks_warn "$svc did not reload $what$why: it restarts in the update window"
            { cat -- "$KS_PENDING" 2>/dev/null || true; echo "$svc"; } | sort -u > "$KS_PENDING.tmp"
            ks_replace "$KS_PENDING.tmp" "$KS_PENDING"
            KS_HELD=1; left=1
        else
            ks_warn "$svc did not reload $what$why: restarting it"
            # (docker restarts the container it has: not named here, one that does not come up counts as "from before this apply")
            [[ ${KS_STACK_RUNTIME:-} != docker || " ${KS_TOUCHED[*]:-} " == *" $svc "* ]] || KS_TOUCHED+=("$svc")
            ks_proxy_restart "$svc" || { ks_warn "$svc did not restart — kiwi-stack logs $svc"; left=1; keep=1; }
        fi
    done
    (( keep )) || rm -f "$(ks_pending_reloads)" "$before"      # (one that did not restart: the next apply tries again)
    (( ! left ))
}

# ---- a part's word on its new settings, before anything of the stack is written -----------
# KS_STACK_CHECKS: "SERVICE|COMMAND" (a module's `preflight`). COMMAND runs with `sh -c` (as
# "exec PROGRAM ARGS": the program itself, for an image without a shell) in a
# throwaway container made like SERVICE's new one: its image, its mounts, its names. It has no
# network, and nothing it writes is kept. The files this apply brings are mounted from a copy,
# the rest from the machine as it is. A command that says no stops the apply before a file of
# the stack is written: every service goes on as it runs. (An nginx that refuses its config
# does not start again, and every site of the machine is gone: 15 Nov 2026, a control node.)
ks_fetch() { # KEY DEST   — the generator's file as a plain copy: nothing replaced, nothing counted
    if [[ -n ${KS_FILES[$1]+there} ]]; then
        printf '%s' "${KS_FILES[$1]}" | base64 -d > "$2"
    else
        cp -- "$(ks_bundle_path "$1")" "$2"
    fi
}
# The two lists as kiwi-modules writes them, in the same form the check reads from a quadlet.
# The installed compose file and a running container still have the old mounts and names.
ks_compose_check() {
    awk '
        function item(v) {
            sub(/^ +/, "", v); sub(/ +$/, "", v)
            if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2)
            if (key == "AddHost") sub(/: +/, ":", v)
            if (v != "") print key "=" v
        }
        /^    [^ #-]/ { key = "" }
        /^    (volumes|extra_hosts):/ {
            key = ($1 == "volumes:" ? "Volume" : "AddHost")
            if (sub(/^[^[]*\[/, "")) { sub(/\] *$/, ""); n = split($0, a, /, +/); for (i = 1; i <= n; i++) item(a[i]) }
            next
        }
        key && /^ +- / { sub(/^ +- /, ""); item($0); next }
        key == "AddHost" && /^      [^ #]/ { item($0) }'
}
ks_preflight_one() { # SERVICE COMMAND   — 0: it takes them, or was not asked; 1: it says no (KS_PREFLIGHT_SAID)
    local svc=$1 cmd=$2 dd=$KS_STACK_DIR KS_STACK_RUNTIME=${KS_STACK_RUNTIME:-podman}
    local tmp q image line src dst rel d args=() same=1 out rc=0 part file dir_mode=O
    KS_PREFLIGHT_SAID=''
    part=$(ks_app_unit bundle "$KS_STACK_RUNTIME" "$dd" "$svc")
    image=$(ks_unit_image <<<"$part")
    # A first apply or a new image: we can only ask an image that is here already.
    [[ -n $image ]] && ks_image_here "$image" || return 0
    tmp=$(mktemp -d "${KS_PREFLIGHT_DIR:-/run}/kiwi-preflight.XXXXXX")
    q=$tmp/quadlet
    if [[ $KS_STACK_RUNTIME == docker ]]; then
        dir_mode=ro      # docker has no disposable overlay for a bind mount
        ks_compose_check <<<"$part" > "$q"
        [[ -f $dd/docker-compose.yml && $part == "$(ks_app_unit here docker "$dd" "$svc")" ]] || same=0
    else
        ks_fetch "quadlet/$svc.container" "$q"
        cmp -s "$q" "$KS_QUADLET_DIR/$svc.container" || same=0
    fi
    while IFS= read -r line; do
        src=${line%%:*}; dst=${line#*:}; dst=${dst%%:*}
        if [[ $KS_STACK_RUNTIME == docker && $src == ./* ]]; then src=$dd/${src#./}; fi
        [[ $src == /* && $dst == /* ]] || continue      # a named volume is the service's data: not asked
        rel=${src#"$dd"/}
        # nginx -t opens its logs for writing. Docker cannot give it a writable overlay of the host's logs.
        if [[ $KS_STACK_RUNTIME == docker && $dst == /var/log/nginx ]]; then
            args+=(--tmpfs "$dst")
        elif [[ $KS_STACK_RUNTIME == docker && $dst == /etc/nginx/acme ]]; then
            # start.sh puts a stand-in there for a public name without a certificate: in a copy
            if ! { mkdir -p "$tmp/acme" && { [[ ! -d $src ]] || cp -a "$src/." "$tmp/acme/"; }; }; then
                rm -rf "$tmp"; ks_warn "$svc could not be asked about its new settings: no room for a copy of its certificates"; return 0
            fi
            args+=(-v "$tmp/acme:$dst")
        elif [[ $src == "$dd"/* ]] && ks_has_file "stack/$rel"; then
            mkdir -p "$tmp/new/$(dirname "$rel")"
            ks_fetch "stack/$rel" "$tmp/new/$rel"
            cmp -s "$tmp/new/$rel" "$src" || same=0
            args+=(-v "$tmp/new/$rel:$dst:ro")
        elif [[ $src == "$dd"/* ]] && ! ks_stack_dir_is_data "$rel"; then
            # Keep the existing directory mount and overlay only the rendered children.
            mkdir -p "$tmp/new/$rel" || return 1
            if [[ -d $src ]]; then args+=(-v "$src:$dst:$dir_mode"); else args+=(-v "$tmp/new/$rel:$dst:ro"); fi
            for file in "${KS_STACK_FILES[@]}"; do
                file=${file%:*}
                [[ $file == "$rel"/* ]] || continue
                mkdir -p "$tmp/new/${file%/*}" && ks_fetch "stack/$file" "$tmp/new/$file" || return 1
                cmp -s "$tmp/new/$file" "$dd/$file" || same=0
                [[ ! -d $src ]] || args+=(-v "$tmp/new/$file:$dst/${file#"$rel"/}:ro")
            done
        elif [[ -d $src ]]; then
            args+=(-v "$src:$dst:$dir_mode")                    # read from the machine, written nowhere
        elif [[ -e $src ]]; then
            args+=(-v "$src:$dst:ro")
        else
            for d in "${KS_STACK_DIRS[@]}"; do          # a folder this apply makes: empty for now
                [[ $d == "$rel" || $d == "$src" ]] || continue
                mkdir -p "$tmp/empty/$rel"; args+=(-v "$tmp/empty/$rel:$dst:$dir_mode"); break
            done
        fi
    done < <(sed -n 's/^Volume=//p' "$q")
    while IFS= read -r line; do args+=(--add-host "$line"); done < <(sed -n 's/^AddHost=//p' "$q")
    # nothing of it changes with this apply: it runs with exactly this already
    if (( same )); then rm -rf "$tmp"; return 0; fi
    if [[ $cmd == "exec "* ]]; then     # an image without a shell: the program itself, its words as they stand
        local direct=()
        read -r -a direct <<<"${cmd#exec }"
        out=$(timeout "${KS_PREFLIGHT_TIMEOUT:-90}" "$KS_STACK_RUNTIME" run --rm --network none --sysctl net.ipv4.ip_nonlocal_bind=1 \
                --security-opt label=disable -e KIWI_CHECK=1 "${args[@]}" --entrypoint "${direct[0]}" "$image" "${direct[@]:1}" 2>&1) || rc=$?
    else
        out=$(timeout "${KS_PREFLIGHT_TIMEOUT:-90}" "$KS_STACK_RUNTIME" run --rm --network none --sysctl net.ipv4.ip_nonlocal_bind=1 \
                --security-opt label=disable -e KIWI_CHECK=1 "${args[@]}" --entrypoint sh "$image" -c "$cmd" 2>&1) || rc=$?
    fi
    rm -rf "$tmp"
    case $rc in
        0) return 0 ;;
        124|125|126|127)    # the question itself failed (time, runtime, no sh in the image): not the part's no
            ks_warn "$svc could not be asked about its new settings (exit $rc): $(tail -n 1 <<<"$out")"
            return 0 ;;
    esac
    KS_PREFLIGHT_SAID=$(tail -n 6 <<<"$out")
    return 1
}
# ---- the machine's own WireGuard keys (kiwi-server rotate NETWORK machine-key) -------------------------
# A script of its own on the machine: the timer runs it every minute, without this library.
KS_WG_SCRIPT=${KS_WG_SCRIPT:-/usr/local/lib/kiwi-stack/wg-key.sh}
ks_wg_script() {
    cat <<'KIWI_WG_KEY'
#!/bin/bash
# kiwi-stack: this machine's own WireGuard keys (kiwi-server rotate NETWORK machine-key). A key is made here and its private half
# never leaves the machine: kiwi-server gets the public half, and the VPN config it renders names that ("# PublicKey = ...")
# with an empty PrivateKey line, which is filled in here. When a config with another private key takes the place of the one a
# tunnel had, both are kept until the tunnel answers: silent for 150 s, it takes the other one, and so on, waiting twice as
# long each time. The master knows both keys meanwhile. kiwi-wg-key.timer runs `watch` every minute; what it needs is on the
# disk, so it goes on after a power cut.
#   make            a new key: its public half on stdout
#   has PUBLIC      whether this machine holds the private half
#   fill FILE       the empty PrivateKey line of a config, from the key it names (3: that key is not here)
#   trial DEST NEW  NEW is about to take DEST's place: both kept when their private keys differ
#   state           a line for each tunnel: NAME PUBLIC works|trial|back
#   tidy [PUBLIC...]   keys no config here names go, but the ones given
#   watch           what the timer runs
set -uo pipefail
umask 077
W=${KIWI_WG_DIR:-/etc/kiwi-server/wireguard}
NET=${KIWI_MESH_NETWORKD:-/etc/systemd/network}
SYS=${KIWI_MESH_SYS:-/sys/class/net}
SILENT=${KIWI_WG_SILENT:-150}
# shellcheck disable=SC1090
[ -f "${KS_STACK_ENV:-/etc/kiwi-server/stack.env}" ] && . "${KS_STACK_ENV:-/etc/kiwi-server/stack.env}"
KIWI_STACK=${KIWI_STACK_BIN:-/usr/local/bin/kiwi-stack}

say() { logger -t kiwi-wg-key -- "$*" 2>/dev/null || true; echo "$*"; }
file_of() { local n=${1//\//_}; n=${n//+/-}; echo "$W/${n%=}.key"; }       # PUBLIC: where its private half lies
valid() { [[ $1 =~ ^[A-Za-z0-9+/]{43}=$ ]]; }
public_of() {   # PRIVATE's public half (the 32 bytes behind the header RFC 8410 gives an X25519 key)
    { printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x6e\x04\x22\x04\x20'; base64 -d <<< "$1"; } 2>/dev/null \
        | openssl pkey -inform DER -pubout -outform DER 2>/dev/null | tail -c 32 | base64 -w0
}
place() {       # TMP DEST: on the disk first, then in its place: never an empty file after a power cut
    sync -- "$1" 2>/dev/null; mv -f -- "$1" "$2" && { sync -- "${2%/*}" 2>/dev/null || true; }
}
private_in() { sed -n 's/^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*//p' "$1" 2>/dev/null | head -n 1; }
named_in() { sed -n 's/^# PublicKey = \([A-Za-z0-9+/]\{43\}=\)$/\1/p' "$1" 2>/dev/null | head -n 1; }      # the key made here it names
address_in() { sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*\([0-9.]*\).*/\1/p' "$1" 2>/dev/null | head -n 1; }
master_in() { sed -n 's/^[[:space:]]*DNS[[:space:]]*=[[:space:]]*\([0-9.]*\).*/\1/p' "$1" 2>/dev/null | head -n 1; }     # the master's VPN address
endpoint_in() { sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' "$1" 2>/dev/null | head -n 1; }
name_of() { case $1 in */kiwi/mesh/a.conf) echo mesh-a ;; */kiwi/mesh/b.conf) echo mesh-b ;; *) echo vpn-client ;; esac; }     # DEST
tunnels() {     # the configs of this machine's tunnels to its masters
    local c
    [ -n "${STACK_DIR:-}" ] || return 0
    for c in "$STACK_DIR"/kiwi/mesh/a.conf "$STACK_DIR"/kiwi/mesh/b.conf ${STACK_VPN_CONTAINER:+"$STACK_DIR/$STACK_VPN_CONTAINER/wg0.conf"}; do
        [ -f "$c" ] && echo "$c"
    done
    return 0
}
make() {
    local der priv pub
    mkdir -p "$W" && chmod 0700 "$W" || exit 1
    der=$(mktemp -p "$W" .new.XXXXXX) || exit 1
    openssl genpkey -algorithm X25519 -outform DER -out "$der" 2>/dev/null
    if [ "$(stat -c %s "$der" 2>/dev/null)" != 48 ]; then rm -f -- "${der:?}"; echo "kiwi-wg-key: openssl made no key here" >&2; exit 1; fi
    priv=$(tail -c 32 "$der" | base64 -w0); rm -f -- "${der:?}"
    pub=$(public_of "$priv")
    valid "$pub" || { echo "kiwi-wg-key: the key openssl made has no public half" >&2; exit 1; }
    printf '%s\n' "$priv" > "$(file_of "$pub").new" && place "$(file_of "$pub").new" "$(file_of "$pub")" || exit 1
    echo "$pub"
}
has() { valid "$1" && [ -s "$(file_of "$1")" ] && [ "$(public_of "$(cat "$(file_of "$1")")")" = "$1" ]; }
fill() {        # FILE
    local pub tmp key line
    pub=$(named_in "$1"); [ -n "$pub" ] && [ -z "$(private_in "$1")" ] || return 0
    has "$pub" || { echo "this machine does not hold the WireGuard key ${pub:0:8}... that ${1##*/} names" >&2; return 3; }
    tmp=$(mktemp -p "${1%/*}" .kiwi-wg.XXXXXX) || return 1
    read -r key < "$(file_of "$pub")"
    while IFS= read -r line || [ -n "$line" ]; do
        [[ $line =~ ^[[:space:]]*PrivateKey[[:space:]]*= ]] && line="PrivateKey = $key"
        printf '%s\n' "$line"
    done < "$1" > "$tmp"
    chmod --reference="$1" "$tmp" 2>/dev/null; chown --reference="$1" "$tmp" 2>/dev/null
    place "$tmp" "$1"
}
end_trial() { [ -d "$W/trial/$1" ] && rm -r -- "${W:?}/trial/${1:?}"; return 0; }     # NAME
trial() {       # DEST NEW
    local a b f n t
    [ -f "$1" ] && [ -f "$2" ] || return 0
    a=$(private_in "$1"); b=$(private_in "$2")
    [ -n "$a" ] && [ -n "$b" ] || return 0
    [ -n "$(named_in "$1")$(named_in "$2")" ] || return 0       # (neither key is one made here: another server's config, a new peer)
    n=$(name_of "$1"); t=$W/trial/$n
    if [ "$a" = "$b" ]; then    # the same key; a trial that runs gets what else is new in its config
        for f in one two; do
            [ -f "$t/$f" ] && [ "$(private_in "$t/$f")" = "$b" ] && cat "$2" > "$t/$f.new" && place "$t/$f.new" "$t/$f"
        done
        return 0
    fi
    if [ "$(address_in "$1")" != "$(address_in "$2")" ]; then end_trial "$n"; return 0; fi      # another peer altogether
    end_trial "$n"; mkdir -p "$t" || return 1
    cat "$1" > "$t/one"; cat "$2" > "$t/two"; date +%s > "$t/since"; echo "$SILENT" > "$t/wait"
    cat "$SYS/kiwi-$n/ifindex" > "$t/ifindex" 2>/dev/null
    [ "$(cat "$1")" = "$(cat "$t/one")" ] && [ "$(cat "$2")" = "$(cat "$t/two")" ] || { end_trial "$n"; return 1; }       # (a full disk)
    sync -- "$t"/* 2>/dev/null
    printf '%s\n' "$1" > "$t/dest.new" && place "$t/dest.new" "$t/dest"        # (last: without it there is no trial)
    if [ -e "$W/back-$n" ]; then rm -f -- "${W:?}/back-$n"; fi
}
ctr() { if [ "${STACK_RUNTIME:-podman}" = podman ]; then podman "$@"; else docker "$@"; fi; }
in_use() {      # TRIAL: does the tunnel run with the config in place (0), or wait for the update window (1)
    local dest name started
    dest=$(cat "$1/dest"); name=$(name_of "$dest")
    if [ "$name" = vpn-client ]; then
        if [ -e "$1/used" ]; then return 0; fi      # (once in use: a container that does not start with it is silence too)
        if ! started=$(ctr container inspect -f '{{.State.StartedAt}}' "$STACK_VPN_CONTAINER" 2>/dev/null); then
            [ "$STACK_RUNTIME" = podman ] || return 1
            started=$(systemctl show -p ExecMainStartTimestamp --value "$STACK_VPN_CONTAINER.service" 2>/dev/null) || return 1
            [ -n "$started" ] || return 1
            started=$(date -d "$started" '+%F %T %z') || return 1
        fi
        # (podman writes "2026-12-22 10:11:12.123456789 +0100 CET": date takes it without the zone's name)
        started=$(date -d "$(awk '{print $1, $2, $3}' <<< "$started")" +%s 2>/dev/null) || return 1
        [ "$started" -ge "$(cat "$1/since")" ] && : > "$1/used"; return
    fi
    [ "$(cat "$NET/kiwi-$name.key" 2>/dev/null)" = "$(private_in "$dest")" ] || return 1
    # systemd-networkd keeps the key an interface was made with: one that is still the same is made anew
    if [ -s "$1/ifindex" ] && [ "$(cat "$SYS/kiwi-$name/ifindex" 2>/dev/null)" = "$(cat "$1/ifindex")" ]; then restart "$dest"; fi
    : > "$1/ifindex"
}
answers() {     # DEST: its master answers through it
    local to; to=$(master_in "$1"); [ -n "$to" ] || return 0
    case $(name_of "$1") in
        vpn-client) ctr exec "$STACK_VPN_CONTAINER" ping -c 3 -W 2 "$to" >/dev/null 2>&1 ;;
        *) ping -c 3 -W 2 -I "kiwi-$(name_of "$1")" "$to" >/dev/null 2>&1 ;;
    esac
}
restart() {     # DEST: the tunnel that reads it, from it
    local ifc
    if [ "$(name_of "$1")" = vpn-client ]; then
        if [ -f "${1%.conf}.resolved.conf" ]; then "$KIWI_STACK" endpoint >/dev/null 2>&1 || "$KIWI_STACK" vpn-restart >/dev/null 2>&1
        else "$KIWI_STACK" vpn-restart >/dev/null 2>&1; fi
        return 0
    fi
    ifc=kiwi-$(name_of "$1")
    ip link delete "$ifc" 2>/dev/null
    bash "$STACK_DIR/kiwi/mesh.sh" >/dev/null 2>&1; networkctl reload 2>/dev/null; sleep 1
    networkctl reconfigure "$ifc" >/dev/null 2>&1; return 0
}
swap() {        # TRIAL: the other config in the place of the one that is there
    local dest other tmp ep
    dest=$(cat "$1/dest"); other=$1/two
    [ "$(private_in "$dest")" = "$(private_in "$1/two")" ] && other=$1/one
    # (a trial whose files are not all there, cut off while it went: the config in place stays)
    [ -n "$(private_in "$other")" ] || { end_trial "${1##*/}"; return 1; }
    tmp=$(mktemp -p "${dest%/*}" .kiwi-wg.XXXXXX) || return 1
    ep=$(endpoint_in "$dest")           # (where the tunnel goes now: a switch to the standby master writes it there)
    sed "s|^\([[:space:]]*Endpoint[[:space:]]*=[[:space:]]*\).*|\1$ep|" "$other" > "$tmp" || { rm -f -- "${tmp:?}"; return 1; }
    chmod --reference="$dest" "$tmp" 2>/dev/null; chown --reference="$dest" "$tmp" 2>/dev/null
    place "$tmp" "$dest"
}
watch() {
    local n t dest now silent wait
    # (never in the middle of an apply: it writes these very files. The next minute looks again)
    exec 8>"${KS_APPLY_LOCK:-/run/kiwi-apply.lock}" && flock -n 8 || return 0
    for n in vpn-client mesh-a mesh-b; do
        t=$W/trial/$n; [ -s "$t/dest" ] || continue
        dest=$(cat "$t/dest"); [ -f "$dest" ] || { end_trial "$n"; continue; }
        in_use "$t" || continue
        if answers "$dest"; then
            if [ "$(private_in "$dest")" = "$(private_in "$t/two")" ]; then say "$n: its master answers with the new WireGuard key"
            else
                say "$n: its master answers with the WireGuard key from before, not with the new one: it stays with that"
                public_of "$(private_in "$t/two")" > "$W/back-$n"
            fi
            end_trial "$n"; continue
        fi
        now=$(date +%s); silent=$(cat "$t/silent" 2>/dev/null)
        [[ $silent =~ ^[0-9]+$ ]] || { echo "$now" > "$t/silent"; continue; }
        wait=$(cat "$t/wait" 2>/dev/null); [[ $wait =~ ^[0-9]+$ ]] || wait=$SILENT
        [ $((now - silent)) -ge "$wait" ] || continue
        swap "$t" || continue
        say "$n: its master has not answered for $((now - silent)) s: it takes its other WireGuard key"
        : > "$t/silent"; : > "$t/ifindex"
        wait=$((wait * 2)); [ "$wait" -le 3600 ] || wait=3600; echo "$wait" > "$t/wait"
        restart "$dest"
    done
    # nothing of its own left: nothing to watch
    if [ -z "$(find "$W" -name '*.key' -print -quit 2>/dev/null)" ] && [ -z "$(ls -A "$W/trial" 2>/dev/null)" ]; then
        systemctl disable -q --now kiwi-wg-key.timer 2>/dev/null
    fi
    return 0
}
state() {
    local c how n
    while read -r c; do
        n=$(name_of "$c"); how=works
        if [ -s "$W/trial/$n/dest" ]; then how=trial; elif [ -e "$W/back-$n" ]; then how=back; fi
        echo "$n $(public_of "$(private_in "$c")") $how"
    done < <(tunnels)
}
tidy() {        # [PUBLIC...]
    local keep=" $* " c f
    while read -r c; do keep+="$(named_in "$c") "; done < <(tunnels)
    for f in "$W"/trial/*/one "$W"/trial/*/two; do [ -f "$f" ] && keep+="$(named_in "$f") "; done
    for f in "$W"/*.key; do
        [ -f "$f" ] || continue
        case $keep in *" $(public_of "$(cat "$f")") "*) ;; *) rm -f -- "${f:?}" ;; esac
    done
}
usage() { echo "usage: kiwi-stack wg-key make|has PUBLIC|state|tidy [PUBLIC...]|fill FILE|trial DEST NEW|watch" >&2; exit 1; }
case ${1:-} in
    make) make ;;
    has) has "${2:-}" ;;
    fill) [[ -n ${2:-} ]] || usage; fill "$2" ;;
    trial) [[ -n ${2:-} && -n ${3:-} ]] || usage; trial "$2" "$3" ;;
    state) state ;;
    tidy) shift; tidy "$@" ;;
    watch) watch ;;
    *) usage ;;
esac
KIWI_WG_KEY
}
ks_wg_install() {
    ks_wg_script | ks_write "$KS_WG_SCRIPT" 0755
    ks_unit kiwi-wg-key.service <<UNIT
[Unit]
Description=Kiwi Server: this machine's own WireGuard keys
After=network-online.target

[Service]
Type=oneshot
ExecStart=$KS_WG_SCRIPT watch
UNIT
    ks_unit kiwi-wg-key.timer <<UNIT
[Unit]
Description=Kiwi Server: does the tunnel answer with its WireGuard key

[Timer]
OnBootSec=60s
OnUnitActiveSec=1min
AccuracySec=5s

[Install]
WantedBy=timers.target
UNIT
}
ks_wg_config() { [[ $1 == "${KS_STACK_PREFIX:-kn}-vpn-client/wg0.conf" || $1 == kiwi/mesh/?.conf ]]; }    # REL: a tunnel to a master
ks_wg_preflight() { # before anything is written: a config that names a key made here, and this machine holds it
    local entry rel text pub
    for entry in "${KS_STACK_FILES[@]:-}"; do
        rel=${entry%:*}
        [[ -n $rel ]] && ks_wg_config "$rel" || continue
        # (in memory only: the config of another machine holds its private key)
        if [[ -n ${KS_FILES[stack/$rel]+there} ]]; then text=$(printf '%s' "${KS_FILES[stack/$rel]}" | base64 -d)
        else text=$(cat -- "$(ks_bundle_path "stack/$rel")"); fi
        [[ ! $text =~ (^|$'\n')[[:space:]]*PrivateKey[[:space:]]*=[[:blank:]]*[^[:space:]] ]] || continue
        [[ $text =~ (^|$'\n')'# PublicKey = '([A-Za-z0-9+/]{43}=) ]] || continue
        pub=${BASH_REMATCH[2]}
        [[ -x $KS_WG_SCRIPT ]] && "$KS_WG_SCRIPT" has "$pub" \
            || ks_die "$rel names the WireGuard key ${pub:0:8}..., which was made on this machine, and it does not hold it (was it" \
                      "installed anew?). Nothing was changed. An apply from kiwi-server gives it another one"
    done
}
ks_wg_put() { # REL MODE   — a tunnel's config: its own key filled in; the one it had kept until the tunnel answers with the new
    local dest=$KS_STACK_DIR/$1 new
    ks_parent_dir "$dest"
    new=$(dirname -- "$dest")/.kiwi-wg-new
    ks_file "stack/$1" "$new" 0600 root:root
    if grep -q '^# PublicKey = ' "$new"; then       # (its key is named: tried before the one it has goes, also one made elsewhere)
        [[ -x $KS_WG_SCRIPT ]] || ks_wg_install
        ks_enable --now kiwi-wg-key.timer
    fi
    if [[ -x $KS_WG_SCRIPT ]]; then
        "$KS_WG_SCRIPT" fill "$new" || ks_die "$1: its WireGuard key could not be filled in: it stays as it was"
        "$KS_WG_SCRIPT" trial "$dest" "$new" || ks_die "$1: the config it has could not be kept: it stays as it was"
    fi
    ks_put "$new" "$dest" "$2" root:root
}

ks_preflight_clean() { rm -rf "${KS_PREFLIGHT_DIR:-/run}"/kiwi-preflight.* 2>/dev/null || true; }
ks_stack_preflight() {
    ks_wg_preflight
    local entry svc
    ks_preflight_clean      # of a run that was killed
    [[ -n ${KS_STACK_CHECKS[*]:-} && -z ${KS_NO_PREFLIGHT:-} ]] || return 0
    for entry in "${KS_STACK_CHECKS[@]}"; do
        svc=${entry%%|*}
        [[ $entry == *"|"* && $svc =~ ^[A-Za-z0-9_.-]+$ ]] || continue
        # (a shell of its own: however it ends, its copy of the files goes, certificates among them)
        if ! ( trap ks_preflight_clean EXIT
               ks_preflight_one "$svc" "${entry#*|}" || { printf '%s\n' "$KS_PREFLIGHT_SAID" >&2; exit 1; } ); then
            ks_die "$svc would not start with its new settings (its own words above). The stack was not touched:" \
                   "every service runs as before. Correct the setting and apply again"
        fi
    done
}

# ---- a new version of an app comes after a backup of it ----------------------------------------------------------------
# The first start of a new version may change an app's data, and no older one opens it any more (Immich 3 to 4). So an app
# whose containers get another image is backed up first, each app for itself. When that backup fails, the app stays on the
# version it runs, with the files it has (ks_stack_keep_app); the rest of the apply goes on, and it fails at its end, naming
# the app. A failed backup never counts as one, however fresh the last good one is.
# KIWI_NO_BACKUP_FOR="APP...": these without a backup, this once (a person said so); KIWI_UPDATE_NO_BACKUP=1: none at all.
# What the backup holds is asked of the script on the machine: SERVICES[app]="its containers".
KS_WAITS=()             # "APP|WHY": the apps that wait for a backup of theirs that works
KS_WAITS_DISK=" "       # those of them whose data's disk is not mounted: they are down, and that fails no apply
KS_KEPT=()              # their containers
KS_KEPT_DUE=()          # those of them an earlier apply left to restart: due again once the app goes on
declare -gA KS_PULL_RESULT=()
KS_PULL_LINE=
KS_PULL_WAIT=()         # also when this machine has a copy, or gave an earlier image the new name
KS_ASKED=()             # images whose newer copy was asked for before the files (ks_stack_pull leaves them)
declare -gA KS_RAN=()   # container -> "ID NAME" of the image it runs, or would start from
KS_WAITING=${KS_WAITING:-/etc/kiwi-server/backup-waits}         # "APP SINCE WHY": for kiwi-stack status

ks_content() { # KEY: the generator's file, on stdout
    if [[ -n ${KS_FILES[$1]+there} ]]; then printf '%s' "${KS_FILES[$1]}" | base64 -d
    elif ks_has_file "$1"; then cat -- "$(ks_bundle_path "$1")"; fi
}
# SERVICE's part of a compose file on stdin, as kiwi-modules writes it (two spaces before its name); without a name the networks
ks_compose_part() { awk -v s="${1:-}" '/^[^ #]/ {top = $0; on = 0} top == "networks:" && s == "" {print} top == "services:" && /^  [^ #]/ {on = ($0 == "  " s ":")} on'; }
ks_app_unit() { # here|bundle RUNTIME DIR SERVICE: what makes this container, installed in DIR or in the bundle: its quadlet, or its part of the compose file
    case $1:$2 in
        here:podman) cat -- "$KS_QUADLET_DIR/$4.container" 2>/dev/null ;;
        here:*) ks_compose_part "$4" < "$3/docker-compose.yml" 2>/dev/null ;;
        bundle:podman) ks_content "quadlet/$4.container" ;;
        *) ks_content stack/docker-compose.yml | ks_compose_part "$4" ;;
    esac || true
}
ks_unit_image() { sed -n -e 's/^Image=//p' -e 's/^    image: //p' | tr -d "\"'" | sed -n 1p || true; }      # (of ks_app_unit, on stdin; to its end: ks_content writes it)
ks_image_id() { # RUNTIME IMAGE: "" when it is not on this machine
    local id
    id=$("$1" image inspect --format '{{.Id}}' "$2" 2>/dev/null | head -n 1) || true
    echo "${id#sha256:}"
}
ks_same_name() { [[ ${1#docker.io/} == "${2#docker.io/}" || ${1#docker.io/library/} == "${2#docker.io/library/}" ]]; }

# With auto_update off an apply brings newer images under the same names (ks_stack_pull). Those of an app with a backup are
# asked for before the files are written: whether it gets a new version is known then
ks_retry_image() { grep -qsxF -- "$1" "${KS_PENDING%/*}/pull-pending" || grep -qxF -- "$1" <<<"${KS_RETRIED:-}"; }
ks_ask_newer() { # IMAGE
    [[ ${KS_STACK_ONLY:-0} != 1 && " ${KS_ASKED[*]} " != *" $1 "* ]] || return 0
    [[ ${KS_STACK_AUTO_UPDATE:-registry} != registry ]] || ks_retry_image "$1" || return 0
    KS_ASKED+=("$1")
    if ks_pull_image "$1"; then ks_went_back_stays "$1"; else ks_warn "cannot pull $1: going on with the copy this machine has"; fi
}
ks_gets_newer() { # RUNTIME DIR SERVICE: does this container come back on another image? KS_RAN: the one it runs now
    local rt=$1 svc=$3 unit want id name now
    unit=$(ks_app_unit here "$1" "$2" "$3"); [[ -n $unit ]] || return 1               # not on this machine yet
    ! grep -Eq "kiwi\.update\.go-back[=:] ?[\"']?true" <<<"$unit" || return 1    # it keeps nothing a new version would change
    want=$(ks_app_unit bundle "$KS_STACK_RUNTIME" "$KS_STACK_DIR" "$svc" | ks_unit_image)
    name=$(ks_unit_image <<<"$unit")
    id=$("$rt" container inspect --format '{{.Image}} {{.Config.Image}}' "$svc" 2>/dev/null | head -n 1) || true
    if [[ -n ${id// } ]]; then name=${id#* }; id=${id%% *}; id=${id#sha256:}; else id=$(ks_image_id "$rt" "$name"); fi
    KS_RAN[$svc]="${id:--} $name"
    [[ -z ${4:-} ]] || return 1      # another container already needs a backup
    [[ -n $want ]] || { ks_say "$svc goes with the new version of its app"; return 0; }
    # another runtime takes every image anew, the newest its name stands for
    [[ $rt == "$KS_STACK_RUNTIME" ]] || { ks_say "$svc moves to $KS_STACK_RUNTIME, which takes its image anew"; return 0; }
    now=$(ks_image_id "$rt" "$want")
    if [[ -n $now ]]; then
        ks_ask_newer "$want"; now=$(ks_image_id "$rt" "$want")
        [[ -z $id || $now != "$id" ]] || return 1                           # the image it runs, whatever it is called
        # (the same name, and auto_update on: only kiwi-stack update brings a newer one, after a backup of its own)
        if [[ ${KS_STACK_AUTO_UPDATE:-registry} == registry ]] && ks_same_name "$name" "$want" && ! ks_retry_image "$want"; then return 1; fi
    fi
    ks_say "$svc gets another image: $name${id:+ (${id:0:12})} goes, $want${now:+ (${now:0:12})} comes"
}

ks_stack_backup_first() { # [RUNTIME DIR]: what the stack moves away from (nothing can stay as it is then)
    local rt=${1:-$KS_STACK_RUNTIME} dir=${2:-$KS_STACK_DIR} note=${KS_PENDING%/*}/backup-pending script app list svc out why due=()
    local -A of=()
    script=$dir/kiwi/backup.sh
    if [[ ! -x $script && ${KIWI_UPDATE_NO_BACKUP:-} != 1 ]] && \
       { [[ -s $note || -f $dir/kiwi/backup/last-success ]] || grep -qsE '^STACK_UNITS="[^"]*-backup\.timer( |")' "$KS_STACK_ENV"; }; then
        ks_warn "The backup script $script is missing. There will be no backup before the new versions."
    fi
    [[ -x $script && ${KIWI_UPDATE_NO_BACKUP:-} != 1 ]] || { rm -f "$note" "$KS_WAITING"; return 0; }
    while read -r app list; do
        [[ " ${KS_STACK_MODULES[*]} " == *" $app "* ]] || continue          # it leaves the machine: its data stays as it is
        for svc in $list; do
            if [[ " ${KS_STACK_READY[*]:-} " != *" $svc "* ]] && ks_gets_newer "$rt" "$dir" "$svc" "${of[$app]:-}"; then due+=("$app"); of[$app]=$list; fi
        done
    done < <(sed -n 's/^SERVICES\[\([a-z0-9-]*\)\]="\(.*\)"$/\1 \2/p' "$script")
    (( ${#due[@]} )) || { rm -f "$note" "$KS_WAITING"; return 0; }
    if [[ ! -f $dir/kiwi/backup/last-success ]]; then
        ks_warn "no backup has worked on this machine yet: no backup before the new version of ${due[*]}"
        rm -f "$KS_WAITING"; return 0
    fi
    KS_KEEP_TMP=$(mktemp -d); out=$KS_KEEP_TMP/said         # (root's alone: what is worked on there holds the stack's secrets)
    install -d -m 0755 "${note%/*}"
    : > "$note.new"
    for app in "${due[@]}"; do
        if [[ " ${KIWI_NO_BACKUP_FOR:-} " == *" $app "* ]]; then ks_warn "$app gets its new version without a backup, as asked"; continue; fi
        ks_say "a backup of $app first"
        if "$script" backup "$app" </dev/null 2>&1 | tee "$out"; then
            # restarted in the update window (KS_HOLD_RESTARTS): `kiwi-stack held` makes another one right before. This one is
            # for a machine that restarts by itself until then: the app starts with its new version there
            [[ ${KS_HOLD_RESTARTS:-0} != 1 ]] || echo "$app ${of[$app]}" >> "$note.new"
            continue
        fi
        why=$(grep . "$out" | tail -n 1 | tr -d '\r|' | cut -c1-200) || true
        # shellcheck disable=SC2086
        if [[ -n ${1:-} ]] || ! ks_stack_keep_app "$app" ${of[$app]}; then
            rm -rf "$KS_KEEP_TMP"
            ks_asks without-backup "$app"
            ks_die "the backup before the new version of $app failed (its own words above), and this apply cannot leave $app as it is:" \
                   "the container runtime, the stack's folder or its network change with it, or an earlier apply broke off half way." \
                   "The stack was not touched: every service runs as before. Repair the backup and apply again, or without one, this once: KIWI_NO_BACKUP_FOR=$app"
        fi
        if grep -q '^backup: .*: the disk of .* is not mounted' "$out"; then
            KS_WAITS_DISK+="$app " why=$(sed -n 's/^backup: [^:]*: \(the disk of .* is not mounted\).*/\1/p' "$out" | head -n 1 | tr -d '|')
        fi
        KS_WAITS+=("$app|${why:-it gave no reason}")
        # (its restart is due since an earlier apply: `kiwi-stack held` still makes a backup before it)
        for svc in ${of[$app]}; do if [[ " ${KS_KEPT_DUE[*]} " == *" $svc "* ]]; then echo "$app ${of[$app]}" >> "$note.new"; break; fi; done
        ks_warn "$app stays on the version it runs: the backup before its new one failed. The rest goes on"
    done
    if [[ -s $note.new ]]; then ks_replace "$note.new" "$note"; else rm -f "$note.new" "$note"; fi
    rm -rf "$KS_KEEP_TMP"
    ks_waits_noted
}
ks_waits_noted() { # KS_WAITING: since when an app waits stays as it was
    local w since
    (( ${#KS_WAITS[@]} )) || { rm -f "$KS_WAITING"; return 0; }
    for w in "${KS_WAITS[@]}"; do
        since=$(awk -v a="${w%%|*}" '$1 == a {print $2; exit}' "$KS_WAITING" 2>/dev/null) || true
        echo "${w%%|*} ${since:-$(date -u +%FT%TZ)} ${w#*|}"
    done > "$KS_WAITING.tmp" && ks_replace "$KS_WAITING.tmp" "$KS_WAITING"
}
ks_waits_said() { # [WORDS BEFORE]
    local w said=''
    for w in "${KS_WAITS[@]}"; do [[ $KS_WAITS_DISK == *" ${w%%|*} "* ]] || said+="${said:+; }${w%%|*} waits for its backup and stays on the version it runs (${w#*|})"; done
    [[ -z $said ]] || echo "${1:-}$said. Without a backup, this once: KIWI_NO_BACKUP_FOR=APP"
}
ks_stack_waits() { # the end of an apply that left an app on its version (one that found more wrong names it with that)
    local said; said=$(ks_waits_said)
    [[ -z $said ]] || ks_not_up "$said"
    ks_images_said
}

# KS_STACK_APPS says what of the bundle is each app's: "APP|its containers|its files|its host units"; stack.env keeps the last
# apply's (STACK_APPS). An app that stays as it is: what the bundle has of it is replaced by what is installed, and what only
# its new version has is left out. Every later step then finds nothing changed of it. 1: this apply changes what it stands on
ks_array_swap() { # ARRAY OUT IN: the words of OUT leave it, those of IN come in the place of the first of them
    local -n ks_arr=$1
    local e x done_=0 new=()
    for e in "${ks_arr[@]}"; do
        if [[ " $2 " != *" $e "* ]]; then new+=("$e"); continue; fi
        (( done_ )) || for x in $3; do new+=("$x"); done
        done_=1
    done
    (( done_ )) || for x in $3; do new+=("$x"); done
    ks_arr=("${new[@]}")
}
ks_stack_keep_app() { # APP CONTAINER...   — the containers as the backup knows them
    local app=$1 e i now='' was='' svc rel n img f new_s new_f new_u old_s old_f old_u out in names=()
    shift
    for i in "${!KS_STACK_APPS[@]}"; do [[ ${KS_STACK_APPS[$i]%%|*} != "$app" ]] || { now=${KS_STACK_APPS[$i]}; n=$i; }; done
    [[ -n $now ]] || return 1
    IFS='|' read -r _ new_s new_f new_u <<<"$now"
    was=$(sed -n 's/^STACK_APPS="\(.*\)"$/\1/p' "$KS_STACK_ENV" 2>/dev/null | tr ';' '\n' | awk -F'|' -v a="$app" '$1 == a {print; exit}') || true
    IFS='|' read -r _ old_s old_f old_u <<<"${was:-$app|$*|$new_f|$new_u}"
    # what it stands on is as it was: the network its containers are in; and with docker what a run that broke off left (its
    # compose file names the new image already, and docker starts the whole stack anew)
    if [[ $KS_STACK_RUNTIME == podman ]]; then
        for e in "${KS_STACK_QUADLETS[@]}"; do
            [[ $e != *.network ]] || [[ $(ks_content "quadlet/$e" | sha256sum) == "$(sha256sum < "$KS_QUADLET_DIR/$e" 2>/dev/null)" ]] || return 1
        done
    else
        [[ $(ks_content stack/docker-compose.yml | ks_compose_part) == "$(ks_compose_part < "$KS_STACK_DIR/docker-compose.yml")" ]] || return 1
    fi
    for svc in $old_s; do
        img=$(ks_app_unit here "$KS_STACK_RUNTIME" "$KS_STACK_DIR" "$svc" | ks_unit_image)
        [[ -n $img ]] || continue
        names+=("$img")
        if [[ ${KS_PULL_RESULT[$img]:-} == new ]]; then KS_PULL_RESULT[$img]=backup; fi
        read -r i e <<<"${KS_RAN[$svc]:-}" || true
        [[ -n $i && $i != - ]] || continue
        if ks_same_name "$e" "$img"; then
            # a newer image under the same name is here (auto_update off): the name goes back to the one it runs
            [[ $(ks_image_id "$KS_STACK_RUNTIME" "$img") == "$i" ]] || "$KS_STACK_RUNTIME" tag "$i" "$img" 2>/dev/null || return 1
        elif [[ $KS_STACK_RUNTIME == docker ]]; then return 1; fi
    done
    # its images: the ones only its new version names are not fetched
    for svc in $new_s; do ks_app_unit bundle "$KS_STACK_RUNTIME" "$KS_STACK_DIR" "$svc" | ks_unit_image; done > "$KS_KEEP_TMP/new-images"
    f=$KS_KEEP_TMP/file
    if [[ $KS_STACK_RUNTIME == docker ]]; then
        # its part of the compose file as it is installed, at the end of the services
        ks_content stack/docker-compose.yml | awk -v out=" $new_s $old_s " '/^[^ #]/ {top = $0; on = 0}
            top == "services:" && /^  [^ #]/ {s = $1; sub(/:$/, "", s); on = index(out, " " s " ")} !on' > "$f"
        for svc in $old_s; do ks_app_unit here docker "$KS_STACK_DIR" "$svc"; done > "$f.app"
        awk -v app="$f.app" 'function its() {while ((getline l < app) > 0) print l; done = 1}
            /^[^ #]/ {if (top == "services:") its(); top = $0} {print} END {if (!done) its()}' "$f" > "$f.yml"
        docker compose -f "$f.yml" config -q >/dev/null 2>&1 || return 1
        KS_FILES[stack/docker-compose.yml]=$(base64 -w0 < "$f.yml")
    else
        out='' in=''
        for svc in $new_s; do out+=" $svc.container"; done
        for svc in $old_s; do
            [[ -f $KS_QUADLET_DIR/$svc.container ]] || continue
            KS_FILES[quadlet/$svc.container]=$(base64 -w0 < "$KS_QUADLET_DIR/$svc.container"); in+=" $svc.container"
        done
        ks_array_swap KS_STACK_QUADLETS "$out" "$in"
    fi
    # the backup goes on as it is for this app: its new version may keep its data elsewhere
    ks_content stack/kiwi/backup.sh | ks_backup_keep "$app" "$KS_STACK_DIR/kiwi/backup.sh" > "$f"
    if [[ -s $f ]]; then
        bash -n "$f" 2>/dev/null || return 1
        KS_FILES[stack/kiwi/backup.sh]=$(base64 -w0 < "$f")
    fi
    ks_array_swap KS_STACK_SERVICES "$new_s" "$old_s"
    for svc in $new_s; do
        if [[ " ${KS_STACK_LEASED[*]:-} " == *" $svc "* ]]; then ks_array_swap KS_STACK_LEASED "$new_s" "$old_s"; break; fi
    done
    out='' in=''
    for e in "${KS_STACK_FILES[@]}"; do if [[ " $new_f " == *" ${e%:*} "* ]]; then out+=" $e"; fi; done
    for rel in $old_f; do
        [[ -f $KS_STACK_DIR/$rel ]] || continue
        KS_FILES[stack/$rel]=$(base64 -w0 < "$KS_STACK_DIR/$rel"); in+=" $rel:$(stat -c %04a "$KS_STACK_DIR/$rel")"
    done
    ks_array_swap KS_STACK_FILES "$out" "$in"
    in=''
    for e in $old_u; do
        [[ -f $KS_SYSTEMD_DIR/$e ]] || continue
        KS_FILES[unit/$e]=$(base64 -w0 < "$KS_SYSTEMD_DIR/$e"); in+=" $e"
    done
    ks_array_swap KS_STACK_UNITS "$new_u" "$in"
    for svc in "${KS_STACK_SERVICES[@]}" "${KS_STACK_READY[@]}"; do
        ks_app_unit bundle "$KS_STACK_RUNTIME" "$KS_STACK_DIR" "$svc" | ks_unit_image
    done > "$KS_KEEP_TMP/still-images"
    out=$(grep -vxFf "$KS_KEEP_TMP/still-images" "$KS_KEEP_TMP/new-images" | tr '\n' ' ') || true
    in=''
    for img in "${names[@]}"; do if [[ " ${KS_STACK_IMAGES[*]} $in " != *" $img "* ]]; then in+=" $img"; fi; done
    ks_array_swap KS_STACK_IMAGES "$out" "$in"
    KS_ASKED+=("${names[@]}")           # (none of its images is fetched under the same name: ks_stack_backup_first looks up to the first newer one)
    KS_STACK_APPS[n]="$app|$old_s|$old_f|$old_u"
    for svc in $old_s; do
        KS_KEPT+=("$svc")
        if grep -qxF -- "$svc" "$KS_PENDING" "$(ks_pending_names)" "$(ks_pending_images)" 2>/dev/null; then KS_KEPT_DUE+=("$svc"); fi
    done
    return 0
}
# The backup script on stdin, with what OLD says of APP: its containers, its folders, what is done before and after
ks_backup_keep() { # APP OLD
    awk -v app="$1" '
        /^[a-z_]+\(\)/ {fn = $1}
        {var = ""; if ($0 ~ /^[A-Z_]+\[/ && index($0, "[" app "]=")) {var = $0; sub(/\[.*/, "", var)}; arm = ($0 == "        " app ")")}
        FNR == NR {if (var != "") said[var] = $0; if (arm) on = 1; if (on) arms[fn] = arms[fn] $0 "\n"; if ($0 == "            ;;") on = 0; next}
        var != "" {print (var in said) ? said[var] : $0; next}
        arm {skip = 1}
        skip {if ($0 == "            ;;") skip = 0; next}
        /^        \*\) / && arms[fn] != "" {printf "%s", arms[fn]}
        {print}' "$2" -
}

ks_stack_folders() { # DIR USER   — the stack's folders in DIR: the rendered files' are root's, the data's are USER's
    local dd=$1 u=$2 d rc path
    for path in "${KS_STACK_FILES[@]}"; do
        path=${path%:*}
        while [[ $path == */* ]]; do
            path=${path%/*}
            [[ ! -L $dd/$path || $(stat -c %u -- "$dd/$path") == 0 ]] || ks_die "$dd/$path is a symbolic link not owned by root. No files were written through it."
        done
    done
    for d in "${KS_STACK_DIRS[@]}"; do
        if [[ $d == /* ]]; then
            rc=0; timeout -k 1 10 test -d "$d" || rc=$?       # (on a server that does not answer, a look at it waits for ever)
            (( rc != 1 )) || install -d -m 0755 -o "$u" -g "$u" "$d"
        elif [[ -d $dd/$d ]]; then
            if ks_stack_dir_is_data "$d"; then
                # its container may own it as another user (Tang's runs as 999): only a directory
                # an older release left to root becomes the stack user's. Changing the owner of a
                # running container's data broke it until its next start.
                # A link is left as it is, and never followed (-h, also when it comes between the two): a container
                # that is root and may write beside it could have any folder of the machine handed to the stack's user
                [[ -L $dd/$d || $(stat -c %u "$dd/$d") != 0 ]] || chown -h "$u:$u" "$dd/$d"
            else   # rendered files live here: root's, writable by nobody else (the Mullvad refresh insists)
                chown -h root:root "$dd/$d"; chmod go-w "$dd/$d"
            fi
        elif ks_stack_dir_is_data "$d"; then
            install -d -m 0755 -o "$u" -g "$u" "$dd/$d"
        else
            install -d -m 0755 "$dd/$d"
        fi
    done
}

ks_seed_before() { # ID   — is it a seed the fleet had before this one, as it says (KS_SEED_FROM)?
    [[ -n ${1:-} && " ${KS_SEED_FROM:-} " == *" $1 "* ]]
}

ks_seed_ours() { # [WHAT IS SAID FIRST]   — are the secrets of this role those of the stack that runs here, or newer ones of it?
    # Before the first step that changes anything (ks_main, ks_stack_standalone: the data disks' keys derive from the seed
    # too), and again before the stack's files. The fleet replaced its seed and says so, by the seeds before this one that a
    # machine may still have (one that was off or skipped in two rotations has not the last of them): what changed with it
    # are secrets the containers read at every start (the fleet keeps the others as they were), and the containers that read
    # them restart later on
    local had
    had=$(ks_env_read STACK_SEED_ID 2>/dev/null) || true
    [[ -n $had && -n ${KS_SEED_ID:-} && $had != "$KS_SEED_ID" ]] || return 0
    ks_seed_before "$had" && return 0
    ks_die "the service secrets of this machine are of another seed ($had) than this network's ($KS_SEED_ID): its databases" \
           "and its data disks do not take the ones that came with this apply.${1:+ $1}" \
           "The network's secrets/seed was lost: restore that file from the network backup." \
           "The whole network was restored from an older backup: rotate its service secrets (kiwi-server rotate NETWORK seed)," \
           "which brings every machine onto one set. To start over with new secrets on an empty stack, remove $KS_STACK_ENV and" \
           "the data directories first"
}

# ---- a change of the container runtime ----------------------------------------------------------------------------------
# Docker and Podman each keep the named volumes in a folder of their own. Until 0.12.0 a change of the runtime left the data with
# the old one without a word: the apps started empty, and after a change back on the data of before, which the next backup
# stored as the newest (29 Dec 2026). Now it is copied while the stack is stopped. The old runtime's volumes are only read. A
# copy grows in a volume of our own (kiwi-copy.NAME, with our label), so one that broke off never looks like the app's. When all
# are whole and the new stack's files are written, they take their places by a rename, and stack.env is written. An apply
# that ends before that puts everything back and starts the old stack again; after it, the new one (ks_change_off).
KS_COPIED=${KS_COPIED:-${KS_PENDING%/*}/volumes-copied}      # a line (tabs) for each copy: APP RUNTIME FROM TO SINCE copied|chosen|done SUM, and begun with the folder of our own as TO
KS_CHANGE='' KS_CHANGE_FILES='' KS_CHANGE_UNITS='' KS_CHANGE_STOPPED=0 KS_CHANGE_KEPT=0 KS_CHANGE_DONE=0 KS_DOCKER_WAS='' KS_FORWARD_WAS=''
KS_READY_RAN=() KS_NEW_FILES='' KS_NEW_UNITS=''
KS_COPIES=()            # "APP copy|aside|clear|keep FROM TO NAME KEY SIZE" (tabs; - for no FROM)
KS_SWITCHED=()          # "TO LEFT OWN" (tabs; - for none): what took its place, to be put back
declare -gA KS_SUMS=() KS_OWN=() KS_OLD_FILE=()     # by TO: the sum of the data, the folder of our own copy. By path: "MODE OWNER CONTENT" of the old stack's files

ks_change_on() { # does this apply change the runtime? KS_CHANGE: the old one, until the stack starts on the new one
    local u t
    [[ -z $KS_CHANGE && -f $KS_STACK_ENV ]] || return 0
    KS_CHANGE=$(ks_env_read STACK_RUNTIME)
    if [[ $KS_CHANGE == "$KS_STACK_RUNTIME" ]]; then KS_CHANGE=''; fi
    [[ -n $KS_CHANGE ]] || return 0
    [[ -x /usr/local/bin/kiwi-stack ]] || ks_die "/usr/local/bin/kiwi-stack is missing: the stack on ${KS_CHANGE^} cannot be stopped for the change to ${KS_STACK_RUNTIME^}. Nothing was changed. Apply once without the change of the runtime, which installs it, then again with it"
    # Docker as it is before the first word to it (its socket starts it), and the forwarding policy it may change
    for u in docker.service docker.socket; do
        if systemctl -q is-active "$u" 2>/dev/null; then KS_DOCKER_WAS+=" active:$u"; fi
        if systemctl -q is-enabled "$u" 2>/dev/null; then KS_DOCKER_WAS+=" enabled:$u"; fi
    done
    for t in iptables ip6tables; do KS_FORWARD_WAS+=" $t:$({ "$t" -S FORWARD 2>/dev/null || true; } | sed -n '1s/^-P FORWARD //p')"; done
    if [[ $(ks_env_read STACK_DIR) == "$KS_STACK_DIR" ]]; then KS_CHANGE_FILES=$(ks_env_read STACK_FILES); fi
    KS_CHANGE_UNITS=$(ks_env_read STACK_UNITS)
    trap ks_change_off EXIT
}
ks_change_late() { # PATH: does this file of the new stack wait for stack.env? The old stack reads the one that is there
    [[ -n $KS_CHANGE ]] && { [[ $1 == kiwi/backup.sh ]] || [[ $1 == docker-compose.yml && $KS_CHANGE == docker ]]; }
}
ks_change_keep() { # the old stack's files and host units as they are, before the new ones are written (in memory: there are secrets in them)
    local entry p
    KS_CHANGE_KEPT=1
    for entry in "${KS_STACK_FILES[@]}"; do
        p=$KS_STACK_DIR/${entry%:*}
        if [[ -f $p ]]; then KS_OLD_FILE[$p]="$(stat -c '%a %U:%G' -- "$p") $(base64 -w0 < "$p")"; else KS_NEW_FILES+=" ${entry%:*}"; fi
    done
    for entry in "${KS_STACK_UNITS[@]}"; do
        p=$KS_SYSTEMD_DIR/$entry
        if [[ -f $p ]]; then KS_OLD_FILE[$p]="$(stat -c '%a %U:%G' -- "$p") $(base64 -w0 < "$p")"; else KS_NEW_UNITS+=" $entry"; fi
    done
}
ks_change_files_back() { # those that were not there go, the others are again as they were
    local p mode owner text
    (( KS_CHANGE_KEPT )) || return 0
    KS_STACK_UNITS=(); for p in $(ks_env_read STACK_UNITS); do KS_STACK_UNITS+=("$p"); done
    KS_STACK_FILES=(); for p in $(ks_env_read STACK_FILES); do KS_STACK_FILES+=("$p:-"); done
    [[ -z $KS_NEW_UNITS ]] || ks_stack_drop_units "$KS_NEW_UNITS" >/dev/null
    [[ -z $KS_NEW_FILES ]] || ks_stack_drop_files "$KS_STACK_DIR" "$KS_NEW_FILES" >/dev/null
    for p in "${!KS_OLD_FILE[@]}"; do
        read -r mode owner text <<<"${KS_OLD_FILE[$p]}"
        base64 -d <<<"$text" | ks_write "$p" "$mode" "$owner" || ks_warn "$p could not be put back as it was"
    done
    [[ $KS_CHANGE != docker ]] || ks_quadlets_drop
    systemctl daemon-reload
}
ks_docker_back() { # Docker was off before a change to it began: off again, also when a container of its own came up with it
    local w
    [[ $KS_CHANGE == podman && $KS_DOCKER_WAS != *active:docker.service* ]] && command -v docker >/dev/null || return 0
    ks_say "docker is switched off again, as it was: its firewall policy could hide the ports of the stack on Podman"
    systemctl disable --now docker.socket docker.service 2>/dev/null
    for w in $KS_DOCKER_WAS; do
        case $w in enabled:*) systemctl enable "${w#*:}" 2>/dev/null ;; active:docker.socket) systemctl start docker.socket 2>/dev/null ;; esac
    done
    for w in $KS_FORWARD_WAS; do [[ -z ${w#*:} ]] || "${w%%:*}" -P FORWARD "${w#*:}" 2>/dev/null; done
}
ks_change_off() { # this apply ends before its stack starts on the new runtime. stack.env says which one has the data
    local dir
    [[ -n $KS_CHANGE ]] || return 0
    trap - ERR EXIT; set +e
    if [[ $(ks_env_read STACK_RUNTIME) == "$KS_STACK_RUNTIME" ]]; then
        (( KS_CHANGE_DONE )) || ks_change_done
        ks_say "this apply broke off after the change to ${KS_STACK_RUNTIME^}, which has all the data now: the stack starts there. Apply again to finish"
        /usr/local/bin/kiwi-stack start || ks_warn "the stack did not start: journalctl -u kiwi-stack"
        return 0
    fi
    ks_volumes_undo
    ks_change_files_back
    ks_docker_back
    (( KS_CHANGE_STOPPED )) || return 0
    ks_say "the change to ${KS_STACK_RUNTIME^} did not go through: the stack starts again on ${KS_CHANGE^}, with its data and files as they were"
    /usr/local/bin/kiwi-stack start || ks_warn "the stack did not start again: journalctl -u kiwi-stack"
    (( ! ${#KS_READY_RAN[@]} )) || /usr/local/bin/kiwi-stack ready start "${KS_READY_RAN[@]}" || ks_warn "${KS_READY_RAN[*]} ran before and did not start again: kiwi-stack ready start"
    dir=$(ks_env_read STACK_DIR); read -ra KS_STACK_LEASED <<<"$(ks_env_read STACK_LEASED)"
    KS_STACK_RUNTIME=$KS_CHANGE KS_STACK_DIR=$dir ks_stack_leased 1
}
ks_change_done() { # stack.env names the new runtime. The backup script first: until it is there, the old one stores the old runtime's data
    local unit entry dst left own
    for entry in "${KS_STACK_FILES[@]}"; do if ks_change_late "${entry%:*}"; then ks_stack_file "$entry"; fi; done
    if [[ $KS_STACK_RUNTIME == podman ]]; then
        # (they are written anew right before the start. Until then a restart would bring Docker back, and its firewall policy)
        for unit in kiwi-stack.service kiwi-stack-update.service kiwi-stack-vpn-restart.service; do
            if [[ -f $KS_SYSTEMD_DIR/$unit ]]; then ks_unit "$unit" < <(sed '/^Requires=docker\.service$/d' "$KS_SYSTEMD_DIR/$unit"); fi
        done
        ks_retire_docker
        ks_resolved_restore
    else
        ks_quadlets_drop
    fi
    ks_stack_drop_units "$KS_CHANGE_UNITS"
    ks_stack_drop_files "$KS_STACK_DIR" "$KS_CHANGE_FILES"
    for entry in "${KS_SWITCHED[@]}"; do
        IFS=$'\t' read -r dst left own <<<"$entry"
        [[ $left == - ]] || ks_say "what ${KS_STACK_RUNTIME^} had in the volume ${dst%/_data} from before is kept in $left ($(ks_volume_size "$left")). Nothing uses it"
    done
    ks_copies_drop || true
    KS_CHANGE_DONE=1
}
ks_change_end() { trap - EXIT; KS_CHANGE=''; }          # the stack starts on the new runtime: from here on this is an apply like any other
ks_change_stop() { # the old stack stops, whole: no container of it runs any more, or the change ends here
    local n s said up='' own
    said=$(timeout 60 "$KS_CHANGE" ps --format '{{.Names}}') || ks_die "${KS_CHANGE^} does not say which containers run. The stack was not touched: every service runs as before"
    for s in $(ks_env_read STACK_READY); do if grep -qxF -- "$s" <<<"$said"; then KS_READY_RAN+=("$s"); fi; done
    own=" $(ks_env_read STACK_SERVICES) $(ks_env_read STACK_READY) "
    KS_CHANGE_STOPPED=1
    /usr/local/bin/kiwi-stack stop || ks_warn "the old stack did not stop cleanly"
    for n in 1 2; do
        said=$(timeout 60 "$KS_CHANGE" ps --format '{{.Names}}') || ks_die "${KS_CHANGE^} does not say which containers still run"
        up=''
        for s in $said; do if [[ $own == *" $s "* ]]; then up+="${up:+ }$s"; fi; done
        [[ -n $up ]] || return 0
        (( n == 1 )) || break
        for s in $up; do        # (docker compose leaves the parts of a profile)
            if [[ $KS_CHANGE == podman ]]; then systemctl stop "$s.service"; else timeout 180 docker stop "$s" >/dev/null && docker rm "$s" >/dev/null; fi || true
        done
    done
    ks_die "containers of the old stack still run after the stop: $up"
}

ks_compose_project() { local p=${1%/}; p=${p##*/}; p=$(tr -cd 'a-z0-9_-' <<<"${p,,}"); printf '%s' "${p#"${p%%[!_-]*}"}"; }      # DIR, as docker compose names it
# Both print "service SERVICE", "volume SERVICE KEY NAME" for each named volume it has, and "unknown WHAT" for one written in
# another way than kiwi-modules writes it: refused, not guessed
ks_compose_volumes() { # PROJECT, the compose file on stdin. NAME: the volume's `name:`, else PROJECT_KEY
    awk -v project="$1" '
        function plain(v) { return v ~ /^".*"$/ || v ~ /^\047.*\047$/ ? substr(v, 2, length(v) - 2) : v }
        function word(v) { return v ~ /^[A-Za-z0-9][A-Za-z0-9_.-]*$/ }
        function unknown(v) { print "unknown " (v == "" ? $1 : v) }
        /^ *(#|$)/ { next }
        /^[^ ]/ { top = $1; if (top ~ /^(services|volumes):$/ && NF > 1 && $2 != "{}") unknown(top); if (top == "include:") unknown(top); if (top == "name:") project = plain($2); next }
        top == "services:" && /^  [^ ]/ {
            svc = plain(substr($1, 1, length($1) - 1)); list = 0
            if ($1 !~ /:$/ || NF > 1 || !word(svc)) unknown(svc); else print "service " svc
            next
        }
        top == "services:" && /^    [^ -]/ {
            list = ($1 == "volumes:")
            if (list && NF > 1 && $2 != "[]" || $1 ~ /^(volumes_from|extends|<<):$/) unknown(svc)
            next
        }
        top == "services:" && list {
            v = $0; if (!sub(/^ +- /, "", v)) { unknown(svc); next }
            v = plain(v)
            if (v ~ /^[.\/~]/) next
            if (v !~ /^[A-Za-z0-9][A-Za-z0-9_.-]*:\//) { unknown(svc); next }
            sub(/:.*/, "", v); use[++n] = svc; key[n] = v
        }
        top == "volumes:" && /^  [^ ]/ { vol = plain(substr($1, 1, length($1) - 1)); there[vol] = 1; if ($1 !~ /:$/ || NF > 1 && $2 != "{}" && $2 != "null") odd[vol] = 1; next }
        top == "volumes:" && /^    name: / && NF == 2 { name[vol] = plain($2); next }
        top == "volumes:" { odd[vol] = 1 }
        END { for (i = 1; i <= n; i++) {
            v = key[i]; if (!(v in name)) name[v] = project "_" v
            if (!(v in there) || v in odd || !word(name[v])) unknown(use[i] " (" v ")"); else print "volume", use[i], v, name[v]
        } }'
}
ks_quadlet_volumes() { # SERVICE, its unit on stdin. NAME: the key itself
    awk -v svc="$1" '
        NR == 1 { print "service " svc }
        /^Volume=[\/.~%]/ { next }
        /^Volume=/ { v = substr($0, 8); if (v !~ /^[A-Za-z0-9][A-Za-z0-9_.-]*:\// || v ~ /^[^:]*\.volume:/) { print "unknown " svc; next } sub(/:.*/, "", v); print "volume", svc, v, v }
        /^Mount=/ || /^PodmanArgs=.*(-v |--volume|--mount)/ { print "unknown " svc }'
}
ks_stack_volumes() { # here|bundle RUNTIME DIR SERVICE...: of the installed stack, or of the one that comes
    local s
    if [[ $2 == podman ]]; then for s in "${@:4}"; do ks_app_unit "$1" podman "$3" "$s" | ks_quadlet_volumes "$s"; done
    elif [[ $1 == here ]]; then ks_compose_volumes "$(ks_compose_project "$3")" < "$3/docker-compose.yml"
    else ks_content stack/docker-compose.yml | ks_compose_volumes "$(ks_compose_project "$3")"; fi
}
ks_mounts() { # RUNTIME: "CONTAINER STATE TYPE NAME FOLDER" (tabs) for each mount of each container, the stopped ones too. 1: no answer
    local ids n
    for n in 1 2 3; do      # (one that goes between the two questions makes the second fail)
        ids=$(timeout 60 "$1" ps -aq) || return 1
        [[ -n $ids ]] || return 0
        # shellcheck disable=SC2086
        ! timeout 60 "$1" container inspect -f '{{$c := .}}{{range .Mounts}}{{$c.Name}}{{"\t"}}{{$c.State.Status}}{{"\t"}}{{.Type}}{{"\t"}}{{.Name}}{{"\t"}}{{.Source}}{{"\n"}}{{end}}' $ids 2>/dev/null | sed 's|^/||; /^$/d' || return 0
        sleep "$n"
    done
    return 1
}
ks_used_by() { # to|from|now FOLDER, the mounts on stdin: the containers with it or something in it. to: every one, the stack's own while they run; from: a running one that is not the stack's; now: every running one
    awk -F'\t' -v mode="$1" -v at="$2/" -v real="$(readlink -m -- "$2")/" -v own=" $(ks_env_read STACK_SERVICES) $(ks_env_read STACK_READY) ${KS_STACK_SERVICES[*]} ${KS_STACK_READY[*]} " '
        index($5 "/", at) != 1 && index($5 "/", real) != 1 { next }
        { runs = $2 !~ /^(exited|created|dead|configured|stopped|initialized)$/; mine = index(own, " " $1 " ") }
        mode == "to" ? !mine || runs : mode == "from" ? !mine && runs : runs { print $1 }' | sort -u | paste -sd' '
}
ks_volume_at() { # RUNTIME NAME: its folder, as the runtime says. 1: no answer, or a driver or options of its own (NFS, a bind)
    local said
    said=$(timeout 60 "$1" volume inspect -f '{{.Driver}} {{len .Options}} {{.Mountpoint}}' "$2" 2>/dev/null) && [[ $said == "local 0 /"* ]] && printf '%s' "${said#local 0 }"
}
ks_volumes_root() { # the folder the new runtime makes its volumes in
    local at
    if [[ $KS_STACK_RUNTIME == podman ]]; then at=$(timeout 60 podman info -f '{{.Store.VolumePath}}'); else at=$(timeout 60 docker info -f '{{.DockerRootDir}}')/volumes; fi \
        && [[ $at == /?*/* ]] && printf '%s' "$at"
}
ks_volume_make() { # NAME LABEL...: in the new runtime
    local root l labels=()
    root=$(ks_volumes_root) || return 1
    # (docker would make such a folder root's, 0755, whatever is in it)
    ! ks_volume_has "$root/$1/_data" || { echo "there is data in $root/$1, and ${KS_STACK_RUNTIME^} does not know the volume" >&2; return 1; }
    for l in "${@:2}"; do labels+=(--label "$l"); done
    timeout 60 "$KS_STACK_RUNTIME" volume create "${labels[@]}" "$1" >/dev/null
}
ks_copies_unnote() { # STATE: what is noted of the new runtime's copies in this state goes
    ! grep -qs $'\t'"$1"$'\t' "$KS_COPIED" || awk -F'\t' -v rt="$KS_STACK_RUNTIME" -v state="$1" '!($2 == rt && $6 == state)' "$KS_COPIED" | ks_write "$KS_COPIED" 0644
}
ks_copies_drop() { # our own copies, finished or not: those with our label, and those noted before they were made (a power cut can make the runtime forget the label, or the volume). The runtime removes them: never one that a container has
    local n at root known ours rc=0
    root=$(ks_volumes_root) && known=$(timeout 60 "$KS_STACK_RUNTIME" volume ls -q) && ours=$(timeout 60 "$KS_STACK_RUNTIME" volume ls -q --filter label=kiwi-stack.copy=yes) || return 1
    ours+=$'\n'$(awk -F'\t' -v rt="$KS_STACK_RUNTIME" '$2 == rt && $6 == "begun" {n = split($4, p, "/"); print p[n - 1]}' "$KS_COPIED" 2>/dev/null || true)
    for n in $(sort -u <<<"$ours"); do
        [[ $n == kiwi-copy.* ]] || continue
        if ! grep -qxF -- "$n" <<<"$known"; then
            [[ -e $root/$n ]] || continue
            timeout 60 "$KS_STACK_RUNTIME" volume create "$n" >/dev/null || true       # (it takes the folder back, and can remove it then)
        fi
        if at=$(ks_volume_at "$KS_STACK_RUNTIME" "$n") && { [[ -d $at ]] || mkdir -p -- "$at"; } && timeout 600 "$KS_STACK_RUNTIME" volume rm "$n" >/dev/null; then continue; fi
        ks_warn "${KS_STACK_RUNTIME^} could not remove the volume $n, a copy that nothing uses. The next change of the runtime tries again"
        rc=1
    done
    (( rc )) || ks_copies_unnote begun
    return "$rc"
}
ks_volume_has() { # FOLDER: is there anything in it? (one that cannot be read counts as filled)
    local f
    [[ -d $1 ]] || return 1
    f=$(find "$1/" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null) || return 0
    [[ -n $f ]]
}
ks_volume_bytes() { { du -s -B1 -- "$1/" 2>/dev/null || true; } | awk '{n = $1} END {if (n !~ /^[0-9]+$/) exit 1; print n}'; }      # 1: no size. (A stack at work removes files while they are counted: du fails then, with a size)
ks_size() { awk -v b="${1:-0}" 'BEGIN { split("B KB MB GB TB", u, " "); i = 1; while (b >= 1000 && i < 5) { b /= 1000; i++ }; printf (i == 1 ? "%d %s" : "%.1f %s"), b, u[i] }'; }
ks_volume_size() { local n; if n=$(ks_volume_bytes "$1"); then ks_size "$n"; else printf 'size unknown'; fi; }      # FOLDER, for a message
ks_volume_facts() { # FOLDER: "FOLDER, SIZE, last written TIME"
    local last
    last=$({ find "$1/" -printf '%Ts\n' 2>/dev/null || true; } | sort -n | tail -n 1)
    printf '%s, %s, last written %s' "$1" "$(ks_volume_size "$1")" "$(date -u -d "@${last:-0}" '+%F %H:%M UTC')"
}
ks_volume_numbers() { # FOLDER BYTES@TIME: that with what is in the folder added, and the later time. BYTES is ? when it cannot be counted
    local n last
    n=$(ks_volume_bytes "$1") || n='?'
    last=$({ find "$1/" -printf '%Ts\n' 2>/dev/null || true; } | sort -n | tail -n 1); last=${last:-0}
    if [[ $n == '?' || $2 == '?'* ]]; then n='?'; else n=$(( n + ${2%@*} )); fi
    printf '%s@%s' "$n" "$(( last > ${2#*@} ? last : ${2#*@} ))"
}
ks_volume_sum() { # FOLDER: one sum over every name in it, with kind, mode, owner, time, size or target, and over what is in every file. 1: something could not be read
    local names files
    names=$(cd -- "$1/" && find . \( -type f -printf '%P\t%y\t%m\t%U:%G\t%Ts\t%s\0' -o -printf '%P\t%y\t%m\t%U:%G\t%Ts\t%l\0' \) | LC_ALL=C sort -z | sha256sum) || return 1
    files=$(cd -- "$1/" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0r sha256sum -- | sha256sum) || return 1
    sha256sum <<<"$names $files" | cut -d' ' -f1
}
ks_copy_known() { # FROM TO: is what lies in TO, unchanged, what a change copied from or to there? Then it is an older state of FROM's data
    local sums sum
    sums=$(awk -F'\t' -v a="$1" -v b="$2" '$3 == a && $4 == b || $3 == b && $4 == a {print $7}' "$KS_COPIED" 2>/dev/null) || true
    [[ -n $sums ]] && sum=$(ks_volume_sum "$2") && [[ -n $sum ]] && grep -qxF -- "$sum" <<<"$sums"
}
ks_copy_note() { # APP FROM TO copied|chosen|done SUM. `done` takes the place of all that was noted of the two folders, the others only of their like
    { awk -F'\t' -v a="$2" -v b="$3" -v all="$4" '!($3 == a && $4 == b || $3 == b && $4 == a) || all != "done" && $6 == "done"' "$KS_COPIED" 2>/dev/null || true
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$KS_STACK_RUNTIME" "$2" "$3" "$(date -u +%FT%TZ)" "$4" "$5"; } | ks_write "$KS_COPIED" 0644
}

ks_volumes_plan() { # what is copied and how, before anything is stopped. What it is not sure of ends the apply
    local old=$KS_CHANGE next=$KS_STACK_RUNTIME dir here there all svc key name to app how src dst size said root oldm nextm olds nexts kind n
    local names=() pairs=() froms=() tos=() ask='' from=" ${KIWI_DATA_FROM:-} " same="The stack was not touched: every service runs as before"
    local first="Apply once without the change of the runtime, then again with it"
    local -A to_of=() from_of=() key_of=() app_of=() stays=() has=()
    KS_COPIES=()
    dir=$(ks_env_read STACK_DIR) all="$(ks_env_read STACK_SERVICES) $(ks_env_read STACK_READY)"
    # shellcheck disable=SC2086
    here=$(ks_stack_volumes here "$old" "$dir" $all) && there=$(ks_stack_volumes bundle "$next" "$KS_STACK_DIR" "${KS_STACK_SERVICES[@]}" "${KS_STACK_READY[@]}") \
        || ks_die "the stack's compose file could not be read: which data goes to ${next^} is not known. $same"
    said=$(sed -n 's/^unknown //p' <<<"$here"$'\n'"$there" | sort -u | paste -sd, | sed 's/,/, /g')
    [[ -z $said ]] || ks_die "kiwi-stack does not understand how the volumes of $said are written, and does not guess where their data is. $same"
    for svc in $all; do
        grep -qxF -- "service $svc" <<<"$here" || ks_die "$svc belongs to the stack on this machine, and what ${old^} runs it by is not there: where its data is is not known. $same. $first"
    done
    for svc in "${KS_STACK_SERVICES[@]}" "${KS_STACK_READY[@]}"; do
        grep -qxF -- "service $svc" <<<"$there" || ks_die "$svc belongs to the new stack, and what ${next^} is to run it by did not come with it. $same"
    done
    while read -r _ svc key name; do
        app=$(ks_env_read STACK_APPS | tr ';' '\n' | awk -F'|' -v s="$svc" 'index(" " $2 " ", " " s " ") {print $1; exit}')
        to=$(awk -v s="$svc" -v k="$key" '$1 == "volume" && $2 == s && $3 == k {print $4; exit}' <<<"$there")
        if [[ -z $to ]]; then stays[$name]=${app:-$svc}; continue; fi
        [[ ${to_of[$name]:-$to} == "$to" && ${from_of[$to]:-$name} == "$name" ]] || ks_die "two volumes of ${app:-$svc} would become one, or one would become two ($name, $to), and kiwi-stack does not guess. $same"
        [[ -n ${to_of[$name]:-} ]] || names+=("$name")
        to_of[$name]=$to from_of[$to]=$name key_of[$name]=$key app_of[$name]=${app:-$svc}
    done < <(grep '^volume ' <<<"$here" || true)
    oldm=$(ks_mounts "$old") && nextm=$(ks_mounts "$next") && olds=$(timeout 60 "$old" volume ls -q) && nexts=$(timeout 60 "$next" volume ls -q) && root=$(ks_volumes_root) \
        || ks_die "Docker or Podman does not say which containers and volumes it has. $same"
    while IFS=$'\t' read -r svc _ kind name _; do       # what the running stack has says whether the files were read right
        [[ $kind == volume && ! $name =~ ^[0-9a-f]{64}$ && " $all " == *" $svc "* ]] || continue
        [[ -n ${to_of[$name]:-}${stays[$name]:-} ]] || ks_die "$svc has the volume $name, which is not in the stack's files on this machine: kiwi-stack does not know where it belongs. $same"
        grep -qxF -- "$name" <<<"$olds" || ks_die "$svc has the volume $name, and ${old^} does not have it in its list: where its data is is not known. $same"
    done <<<"$oldm"
    for name in "${!stays[@]}"; do
        app=${stays[$name]}
        [[ -z ${to_of[$name]:-} ]] && grep -qxF -- "$name" <<<"$olds" || continue
        n=0; if [[ " ${KS_STACK_MODULES[*]} ${KS_STACK_SERVICES[*]} ${KS_STACK_READY[*]} " == *" $app "* ]]; then n=1; fi
        if ! src=$(ks_volume_at "$old" "$name"); then
            (( ! n )) || ks_die "$app has the volume $name, with a driver or options of its own, and in the new stack it has no volume that this one becomes. $same. $first"
            continue
        fi
        froms+=("$src")
        if (( ! n )); then
            ks_say "$app has no volume $name in the new stack: its data stays with ${old^}, in $src ($(ks_volume_size "$src"))"
        elif ks_volume_has "$src"; then ks_die "$app has data in the volume $name ($src), and in the new stack it has no volume that this one becomes. $same. $first"; fi
    done
    # first where everything lies: nothing is made or moved while one could be another
    for name in "${names[@]}"; do
        to=${to_of[$name]} app=${app_of[$name]} src=-
        if grep -qxF -- "$name" <<<"$olds"; then
            src=$(ks_volume_at "$old" "$name") && [[ -d $src ]] || ks_die "the volume $name of $app has a driver or options of its own, or ${old^} does not say where it is: kiwi-stack cannot copy its data. $same"
            froms+=("$src")
        fi
        dst=$root/$to/_data
        if grep -qxF -- "$to" <<<"$nexts"; then
            dst=$(ks_volume_at "$next" "$to") && [[ $dst == */_data ]] || ks_die "${next^}'s volume $to for $app has a driver or options of its own, or ${next^} does not say where it is. $same"
            [[ ! -d $dst || $(stat -c %d -- "$dst") == "$(stat -c %d -- "$root")" ]] || ks_die "${next^}'s volume $to for $app lies on a disk of its own ($dst): kiwi-stack cannot put a copy in its place. $same"
        elif ks_volume_has "$dst"; then ks_die "there is data in $dst, and ${next^} does not know the volume $to, which $app is to have. $same"; fi
        [[ $(readlink -m -- "$root") == "$(readlink -m -- "${dst%/*/*}")" ]] || ks_die "${next^} keeps the volume $to of $app in $dst and makes new ones in $root. $same"
        tos+=("$dst")
        pairs+=("$name"$'\t'"$src"$'\t'"$dst")
    done
    for src in "${froms[@]}"; do for dst in "${tos[@]}"; do
        if [[ $(readlink -m -- "$src")/ == "$(readlink -m -- "$dst")"/* || $(readlink -m -- "$dst")/ == "$(readlink -m -- "$src")"/* || $src -ef $dst ]]; then
            ks_die "Docker and Podman would keep data of the stack in the same folder ($src, $dst). $same"
        fi
    done; done
    for n in "${pairs[@]}"; do
        IFS=$'\t' read -r name src dst <<<"$n"
        to=${to_of[$name]} app=${app_of[$name]} how=copy size=0
        said=$(ks_used_by to "$dst" <<<"$oldm"$'\n'"$nextm")
        [[ -z $said ]] || ks_die "the volume $to of ${next^}, which $app is to have, is used by $said. $same"
        [[ $from != *" $app:$old "* || $from != *" $app:$next "* ]] || ks_die "KIWI_DATA_FROM names both runtimes for $app. $same"
        if [[ $src != - ]]; then
            said=$(ks_used_by from "$src" <<<"$oldm"$'\n'"$nextm")
            [[ -z $said ]] || ks_die "$said, which is not the stack's, runs on the volume $name of $app. $same"
            size=$(ks_volume_bytes "$src") || ks_die "how large the volume $name of $app is ($src) could not be found out. $same"
        fi
        if ks_volume_has "$dst"; then
            if [[ $from == *" $app:$next "* ]]; then how=keep
            elif [[ $src == - ]]; then how=ask; if [[ $from == *" $app:$old "* ]]; then how=clear; fi
            elif [[ $from == *" $app:$old "* ]] || ks_copy_known "$src" "$dst"; then how=aside
            else how=ask; fi
        elif [[ $src == - ]]; then ks_say "$app has no volume $name in ${old^} yet: nothing to copy"; continue
        elif [[ $from == *" $app:$next "* ]]; then
            ! ks_volume_has "$src" || ks_die "KIWI_DATA_FROM says $app:$next, and ${next^} has nothing in the volume $to, while ${old^} has: $(ks_volume_facts "$src"). $same"
            continue            # (empty on both sides: what the old app writes there at its stop is not what was asked for)
        fi
        if [[ $how == ask ]]; then
            if [[ $src == - ]]; then ks_warn "$app has no volume $name in ${old^}, which it runs on now, and ${next^} has data for it: $(ks_volume_facts "$dst")"
            else ks_warn "$app has data in both runtimes. ${old^}, which it runs on now: $(ks_volume_facts "$src"). ${next^}: $(ks_volume_facts "$dst")"; fi
            [[ " $ask " == *" $app "* ]] || ask+="${ask:+ }$app"
            # an app's volumes together, for ks_asks
            [[ $src == - ]] || has[$old $app]=$(ks_volume_numbers "$src" "${has[$old $app]:-0@0}")
            has[$next $app]=$(ks_volume_numbers "$dst" "${has[$next $app]:-0@0}")
            continue
        fi
        [[ $how == keep && $src == - ]] || KS_COPIES+=("$app"$'\t'"$how"$'\t'"$src"$'\t'"$dst"$'\t'"$to"$'\t'"${key_of[$name]}"$'\t'"$size")
    done
    for app in $ask; do ks_asks data-from "$app" "$old" "docker=${has[docker $app]:--}" "podman=${has[podman $app]:--}"; done
    [[ -z $ask ]] || ks_die "${ask// /, }: ${next^} has data too (above), and kiwi-stack does not guess which is right. $same." \
        "Say it with this apply, for each app: KIWI_DATA_FROM=\"${ask// /:$old }:$old\", or :$next. What the other runtime has is kept"
    ks_copies_drop || ks_die "copies of an earlier change are in the way (above). $same"
    nexts=$(timeout 60 "$next" volume ls -q) || ks_die "${next^} does not say which volumes it has. $same"
    ! grep '^kiwi-copy\.' <<<"$nexts" || ks_die "${next^} has volumes of that name (above) which are not kiwi-stack's, and the copies are made under such names. $same"
    for n in "$root"/kiwi-copy.*/_data; do
        ! ks_volume_has "$n" || ks_die "there is data in $n which is not kiwi-stack's, and the copies are made under such names. $same"
    done
    ks_volumes_room
}
ks_volumes_room() { # is there room for the copies? Asked again when the new images are here
    local c how size at n sum free
    local -A need=()
    for c in "${KS_COPIES[@]}"; do
        IFS=$'\t' read -r _ how _ at _ _ size <<<"$c"
        [[ $how == copy || $how == aside ]] || continue
        while [[ ! -d $at ]]; do at=${at%/*}; at=${at:-/}; done
        at=$(df --output=target -- "$at" | tail -n 1)
        sum=${need[$at]:-0}; need[$at]=$(( sum + size + size / 10 ))
    done
    for at in "${!need[@]}"; do
        n=${need[$at]} free=$(df -B1 --output=avail -- "$at" | tail -n 1)
        (( free >= n )) || ks_die "the data of the named volumes is copied from ${KS_CHANGE^} to ${KS_STACK_RUNTIME^}: $(ks_size "$n") are needed on $at, $(ks_size "$free") are free. The stack was not touched: every service runs as before. Make room and apply again"
    done
}
ks_volumes_quiet() { # nothing runs on what is copied, on either side
    local c src dst mounts used
    (( ${#KS_COPIES[@]} )) || return 0
    mounts=$(ks_mounts docker && ks_mounts podman) || ks_die "Docker or Podman does not say which containers it has"
    for c in "${KS_COPIES[@]}"; do
        IFS=$'\t' read -r _ _ src dst _ <<<"$c"
        used=$(ks_used_by to "$dst" <<<"$mounts")
        if [[ -z $used && $src != - ]]; then used=$(ks_used_by now "$src" <<<"$mounts"); fi
        [[ -z $used ]] || ks_die "a container runs on a volume that is being copied: $used"
    done
}
ks_volumes_copy() { # the old stack is stopped: each volume into one of our own in the new runtime, whole, or this apply ends
    local c app how src dst to key size sum own nexts labels
    (( ${#KS_COPIES[@]} )) || return 0
    ks_volumes_quiet
    nexts=$(timeout 60 "$KS_STACK_RUNTIME" volume ls -q) || ks_die "${KS_STACK_RUNTIME^} does not say which volumes it has"
    for c in "${KS_COPIES[@]}"; do
        IFS=$'\t' read -r app how src dst to key size <<<"$c"
        [[ $how != clear ]] || continue
        if [[ $how == keep ]]; then
            KS_SUMS[$dst]=$(ks_volume_sum "$src") || ks_die "$src could not be read"
            continue
        fi
        labels=(); if [[ $KS_STACK_RUNTIME == docker ]]; then labels=("com.docker.compose.project=$(ks_compose_project "$KS_STACK_DIR")" "com.docker.compose.volume=$key"); fi
        grep -qxF -- "$to" <<<"$nexts" || ks_volume_make "$to" "${labels[@]}" || ks_die "${KS_STACK_RUNTIME^} could not make the volume $to for $app"
        ks_copy_note "$app" "$src" "${dst%/*/*}/kiwi-copy.$to/_data" begun -       # (on the disk before the volume is made: then it is ours, whatever the runtime still knows)
        ks_volume_make "kiwi-copy.$to" kiwi-stack.copy=yes && own=$(ks_volume_at "$KS_STACK_RUNTIME" "kiwi-copy.$to") && ! ks_volume_has "$own" \
            && [[ $(stat -c %d -- "$own") == "$(stat -c %d -- "${dst%/*}")" ]] || ks_die "${KS_STACK_RUNTIME^} could not make a volume for the copy of $to of $app beside it"
        KS_OWN[$dst]=$own
        ks_say "$app: copying the volume $to from ${KS_CHANGE^} to ${KS_STACK_RUNTIME^} ($(ks_volume_size "$src"))"
        cp -dR --preserve=mode,ownership,timestamps,links,xattr -T -- "$src/" "$own" || ks_die "the volume $to of $app could not be copied"
        if [[ -e ${KS_SELINUX:-/sys/fs/selinux/enforce} ]]; then chcon -R -h -t container_file_t -l s0 -- "$own" || ks_die "$own did not take the SELinux label of a volume"; fi       # (the one both runtimes give a volume)
        sum=$(ks_volume_sum "$src") && [[ -n $sum && $sum == "$(ks_volume_sum "$own")" ]] || ks_die "the copy of the volume $to of $app is not the same as the original"
        ks_sync "$own" -f || ks_die "the copy of the volume $to of $app could not be written to the disk"
        KS_SUMS[$dst]=$sum
    done
    ks_volumes_quiet
}
ks_volumes_switch() { # the new stack's files are written: the copies take their places, right before stack.env. Nothing is deleted: what is there goes aside
    local c app how src dst to left own
    (( ${#KS_COPIES[@]} )) || return 0
    ks_volumes_quiet
    for c in "${KS_COPIES[@]}"; do
        IFS=$'\t' read -r app how src dst _ <<<"$c"
        case $how in copy|aside) ks_copy_note "$app" "$src" "$dst" copied "${KS_SUMS[$dst]}" ;; keep) ks_copy_note "$app" "$src" "$dst" chosen "${KS_SUMS[$dst]}" ;; esac
    done
    for c in "${KS_COPIES[@]}"; do
        IFS=$'\t' read -r app how src dst to _ <<<"$c"
        [[ $how != keep ]] || continue
        left=- own=${KS_OWN[$dst]:--}
        if ks_volume_has "$dst"; then
            [[ $how != copy ]] || ks_die "there is data in $dst now, which was not there before"
            left=${dst%/*}.left-$(date -u +%FT%H%M%SZ)
            while [[ -e $left ]]; do sleep 1; left=${dst%/*}.left-$(date -u +%FT%H%M%SZ); done
        fi
        [[ $how != clear || $left != - ]] || continue
        KS_SWITCHED+=("$dst"$'\t'"$left"$'\t'"$own")
        if [[ $left != - ]]; then mv -T -- "$dst" "$left" || ks_die "$dst could not be put aside"
        elif [[ -d $dst ]]; then rmdir -- "$dst" || ks_die "$dst is not empty any more"; fi
        if [[ $own != - ]]; then mv -T -- "$own" "$dst" || ks_die "the copy of the volume $to of $app could not take its place"
        else        # (as the folder that was there: the app may have a user of its own)
            mkdir -- "$dst" && chown --reference="$left" -- "$dst" && chmod --reference="$left" -- "$dst" || ks_die "$dst could not be made"
            if [[ -e ${KS_SELINUX:-/sys/fs/selinux/enforce} ]]; then chcon --reference="$left" -- "$dst" || ks_die "$dst did not take the SELinux label of a volume"; fi
        fi
        ks_sync "${dst%/*/*}" -f || ks_die "the volume $to of $app could not be written to the disk"
    done
}
ks_volumes_undo() { # stack.env still names the old runtime: the new one's volumes are again as they were, our copies go
    local n dst left own
    for (( n = ${#KS_SWITCHED[@]} - 1; n >= 0; n-- )); do
        IFS=$'\t' read -r dst left own <<<"${KS_SWITCHED[n]}"
        [[ $left == - || -e $left ]] || continue            # (it had not begun)
        if [[ $own == - ]]; then [[ ! -d $dst ]] || rmdir -- "$dst"
        elif [[ ! -e $own && -e $dst ]]; then mv -T -- "$dst" "$own"; fi         # (our copy only when it is not at its first place any more)
        if [[ $left != - ]]; then
            [[ ! -e $dst ]] && mv -T -- "$left" "$dst" || ks_warn "the data ${KS_STACK_RUNTIME^} had in $dst could not be put back. It is in $left"
        elif [[ ! -e $dst ]]; then mkdir -- "$dst"; fi
    done
    ks_copies_unnote copied; ks_copies_unnote chosen
    ! command -v "$KS_STACK_RUNTIME" >/dev/null || ks_copies_drop
}
ks_volumes_said() { # stack.env names the runtime the copies are for: said once, also by the next apply after a power cut
    local app rt from to state sum c how
    # Choosing the empty side also left a folder beside this volume. There is no copy or checksum in this case.
    for c in "${KS_COPIES[@]}"; do
        IFS=$'\t' read -r app how from to _ <<<"$c"
        [[ $how != clear ]] || ks_copy_note "$app" "$from" "$to" "done" - || ks_warn "The old folder for $app could not be recorded."
    done
    grep -qsE $'\t(copied|chosen)\t' "$KS_COPIED" || return 0
    while IFS=$'\t' read -r app rt from to _ state sum; do
        [[ $rt == "$KS_STACK_RUNTIME" && ( $state == copied || $state == chosen ) ]] || continue
        if [[ $state == copied ]]; then ks_say "$app: ${rt^} has all its data now, in $to. The old copy stays in $from ($(ks_volume_size "$from")). Nothing uses it"
        else ks_say "$app goes on with the data ${rt^} has, in $to, as asked. The other data stays in $from ($(ks_volume_size "$from")). Nothing uses it"; fi
        ks_copy_note "$app" "$from" "$to" "done" "$sum"
    done < <(cat -- "$KS_COPIED")
}

ks_env_read() { sed -n "s/^$1=//p" "$KS_STACK_ENV" | tr -d '"'; }
# Keep simple values bare for older readers. Quote paths and address lists as one assignment.
ks_env_scalar() {
    if [[ $2 =~ ^[[:alnum:]_./:@%+=,-]*$ ]]; then printf '%s=%s\n' "$1" "$2"
    else printf '%s="%s"\n' "$1" "$2"; fi
}
# Keep the requested files in the private note while an IPv4 start uses their filtered copies.
ks_bridge_files() { # restore | fallback
    local whole file q data four now key prior dir=$KS_QUADLET_DIR
    whole=$(ks_pending_whole)
    local svc KS_BRIDGE_FILES=()
    if [[ $KS_STACK_RUNTIME == docker ]]; then
        dir=$KS_STACK_DIR KS_BRIDGE_FILES=(docker-compose.yml)
    else
        mapfile -t KS_BRIDGE_FILES < <(awk '$1 ~ /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*\.network$/ {print $1}' "$whole")
        for svc in ${STACK_SERVICES:-} ${STACK_READY:-} ${STACK_LEASED:-} "${KS_STACK_SERVICES[@]}" "${KS_STACK_READY[@]}" "${KS_STACK_LEASED[@]}"; do
            KS_BRIDGE_FILES+=("$svc.container")
        done
    fi
    if [[ $1 == fallback ]] && ! grep -q '^@ ' "$whole"; then
        {
            cat "$whole" || return 1
            for q in "${KS_BRIDGE_FILES[@]}"; do
                [[ -f $dir/$q ]] || continue
                printf '@ %s - ' "$q"
                base64 -w0 < "$dir/$q" || return 1
                echo
            done
        } | ks_write "$whole" 0600 || return 1
    fi
    while read -r key q prior data; do
        [[ $key == @ ]] || continue
        [[ $q =~ ^[a-zA-Z0-9_.-]+$ && " ${KS_BRIDGE_FILES[*]} " == *" $q "* ]] || continue
        file=$dir/$q
        [[ -f $file && ! -L $file ]] || continue
        now=$(base64 -w0 < "$file") || return 1
        # Its new image is still to come: ks_pull_waits put the old quadlet back, and only that one can start.
        if [[ $q == *.container && $(sha256sum < "$file") == "$prior  -" ]] &&
           grep -qsxF -- "$(base64 -d <<<"$data" | ks_unit_image)" "${whole%/*}/pull-pending"; then data=$now; fi
        [[ $1 == fallback || $now != "$data" ]] || continue
        four=$(base64 -d <<<"$data" | ks_network_v4 | base64 -w0) || return 1
        # Do not undo an edit made since the interrupted apply.
        [[ $now == "$four" || $now == "$data" || $(sha256sum < "$file") == "$prior  -" ]] || continue
        [[ $1 != fallback ]] || data=$four
        [[ $now == "$data" ]] || base64 -d <<<"$data" | ks_write "$file" 0600 || return 1
    done < "$whole"
}
# A cut just after the note, or the IPv4 fallback, can leave the request only in the note.
ks_bridge_requested() { # FILE NOTE
    awk -v file="$1" '$1 == "@" && $2 == file {print $4}' "$2" | base64 -d
}
# The note precedes the first file. A boot between two renames needs the remaining files too.
ks_note_bridge() {
    local q name before after changed dir=$KS_QUADLET_DIR prefix=quadlet files=() note=() want payload
    local whole=${KS_PENDING_WHOLE:-${KS_PENDING%/*}/whole-pending}
    if [[ $KS_STACK_RUNTIME == docker ]]; then
        after=$(ks_content stack/docker-compose.yml | ks_compose_part)
        if ! ks_network_ipv6 "$after" && ! ks_network_ipv6 "${KS_BEFORE_NETWORKS:-}"; then
            [[ -s $whole ]] && grep -q '^@want true ' "$whole" || return 0
            local KS_BEFORE_NETWORKS
            KS_BEFORE_NETWORKS=$(ks_bridge_requested docker-compose.yml "$whole" | ks_compose_part)
        fi
        ks_compose_changed "$after" || return 0
        want=false; if ks_network_ipv6 "$after"; then want=true; fi
        note=(docker "@want $want $KS_COMPOSE_BRIDGE") dir=$KS_STACK_DIR prefix=stack files=(docker-compose.yml)
    else
        for q in "${KS_STACK_QUADLETS[@]}"; do
            case $q in *.network|*.container) files+=("$q") ;; esac
            [[ $q == *.network ]] || continue
            before='' changed=0
            after=$(ks_content "quadlet/$q")
            if [[ -f $dir/$q ]]; then before=$(<"$dir/$q"); [[ $before == "$after" ]] || changed=1; fi
            name=$(sed -n 's/^NetworkName=//p' <<<"$after")
            if ! ks_network_ipv6 "$after" && ! ks_network_ipv6 "$before"; then
                [[ -s $whole ]] || continue
                # A way back to IPv4 that waits already is noted again, with the ports and files of this bundle.
                if ! grep -qxF "@want false $name $q" "$whole"; then
                    before=$(ks_bridge_requested "$q" "$whole")
                    ks_network_ipv6 "$before" || continue
                fi
                changed=1
            fi
            if [[ -n $name ]] && ks_bridge_changed "$name" "$before" "$after" "$changed" "$q $name" && podman network exists "$name" 2>/dev/null; then
                want=false; if ks_network_ipv6 "$after"; then want=true; fi
                note+=("$q $name" "@want $want $name $q")
            fi
        done
        (( ${#note[@]} )) || return 0
        note+=("@ports ${KS_STACK_PORTS[*]:-}" "@units ${KS_STACK_QUADLETS[*]}")
    fi
    if [[ " ${KS_STACK_RA[*]:-} " == *" none "* ]]; then note+=("@ra none"); fi
    payload=$(
        printf '%s\n' "${note[@]}"
        for q in "${files[@]}"; do
            before=${KS_BEFORE[$dir/$q]:--}
            printf '@ %s %s ' "$q" "${before%% *}"
            ks_content "$prefix/$q" | base64 -w0 || return 1
            echo
        done
    ) && ks_write "$(ks_pending_whole)" 0600 <<<"$payload" || ks_die "The bridge change could not be saved. The stack files have not changed."
}
# The service can be up on the fallback. Only a matching bridge completes the replacement.
ks_bridge_ready() {
    local want name q field=IPv6Enabled
    [[ -s $1 ]] || return 0
    [[ $KS_STACK_RUNTIME != docker ]] || field=EnableIPv6
    while read -r want name q; do
        if [[ -n $q ]] && ! ks_bridge_current "$q" "$name"; then continue; fi
        [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || continue
        # A failed container start can leave the new bridge under the IPv4 fallback.
        if [[ $want == true ]]; then
            if [[ -n $q ]]; then ks_network_ipv6 "$(<"$KS_QUADLET_DIR/$q")" || return 1
            else ks_network_ipv6 "$(ks_compose_networks)" || return 1; fi
        fi
        [[ $("$KS_STACK_RUNTIME" network inspect --format "{{.$field}}" "$name" 2>/dev/null) == "$want" ]] || return 1
    done < <(sed -n 's/^@want //p' "$1")
}
ks_bridge_users() { # NAME: check every holder before stopping even the first one
    local name=$1 users svc profile outside=() extra=()
    local ready=" ${STACK_READY:-${KS_STACK_READY[*]:-}} " leased=" ${STACK_LEASED:-${KS_STACK_LEASED[*]:-}} "
    local own=" ${STACK_SERVICES:-${KS_STACK_SERVICES[*]:-}} "
    [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || return 1
    users=$("$KS_STACK_RUNTIME" ps -a --filter "network=$name" --format '{{.Names}}') || {
        ks_warn "The containers on $name could not be checked. The bridge change will wait."; return 1
    }
    while read -r svc; do
        [[ -n $svc ]] || continue
        if [[ $ready$leased == *" $svc "* ]]; then extra+=("$svc")
        elif [[ $own != *" $svc "* ]]; then outside+=("$svc"); fi
    done <<<"$users"
    if (( ${#outside[@]} )); then
        ks_warn "The bridge change will wait. Move the remaining containers (${outside[*]}) off $name and apply again."
        return 1
    fi
    for svc in "${extra[@]}"; do
        if [[ $KS_STACK_RUNTIME == podman ]]; then systemctl stop "$svc.service" || return 1
        else
            profile=kiwi-ready
            [[ $leased != *" $svc "* ]] || profile=kiwi-leased
            docker compose --file "$KS_STACK_DIR/docker-compose.yml" --profile "$profile" rm --stop --force "$svc" || return 1
        fi
        if [[ $leased == *" $svc "* ]]; then rm -f "${KS_LEASE_RUN:-/run/kiwi-lease}"/state-*; fi
    done
}
ks_podman_remove_network() { # NAME [ -f for the original subnet change ]
    local netname=$1
    shift
    ks_say "The stack network $netname changed. The stack will stop while Podman replaces it."
    if [[ ${starting_bridge:-} == start ]]; then
        systemctl stop kiwi-stack.target || return 1
        local units=()
        mapfile -t units < <(units_down)
        (( ! ${#units[@]} )) || systemctl stop "${units[@]}" || return 1
    else systemctl stop kiwi-stack.service 2>/dev/null || [[ $# -gt 0 ]] || return 1; fi
    if ! podman network rm "$@" "$netname" >/dev/null; then
        if (( $# )); then ks_warn "could not remove network $netname — podman network rm -f $netname by hand"
        else
            # A container outside this stack may still be using it. Never remove that container.
            if [[ ${starting_bridge:-} != start ]]; then
                ks_bridge_files fallback && systemctl start kiwi-stack.service || ks_warn "The stack could not start on IPv4."
            fi
            ks_warn "Podman could not remove $netname. Check which containers use it and apply again."
            return 1
        fi
    fi
}
ks_podman_network_unit() { # QUADLET NAME
    # The generated oneshot stays active after the network is gone. Stop it so it runs at the next start.
    if ! podman network exists "$2" 2>/dev/null; then
        systemctl stop "${1%.network}-network.service" 2>/dev/null || true
    fi
}
ks_bridge_current() {
    [[ $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*\.network$ && -f $KS_QUADLET_DIR/$1 &&
       $(sed -n 's/^NetworkName=//p' "$KS_QUADLET_DIR/$1") == "$2" ]]
}
ks_podman_whole() { # the network quadlets that changed, saved for a retry or the update window
    local q name
    local -a KS_STACK_PORTS=() KS_STACK_QUADLETS=()
    while read -r q name; do
        case $q in
            @ports) read -ra KS_STACK_PORTS <<<"$name"; continue ;;
            @units) read -ra KS_STACK_QUADLETS <<<"$name"; continue ;;
            @|@want|@ra) continue ;;
        esac
        [[ $q =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*\.network$ && $name =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || return 1
        if ! ks_bridge_current "$q" "$name"; then
            ks_warn "The network change for $q is obsolete. Podman will leave $name alone."
            continue
        fi
        if ks_network_ipv6 "$(<"$KS_QUADLET_DIR/$q")"; then ks_keep_ra; fi
        if podman network exists "$name" 2>/dev/null; then
            ks_bridge_users "$name" && ks_podman_remove_network "$name" || return 1
        fi
        ks_podman_network_unit "$q" "$name"
    done < "$(ks_pending_whole)"
    if (( ${#KS_STACK_QUADLETS[@]} )) && command -v ufw >/dev/null 2>&1; then
        if [[ ${starting_bridge:-} == start ]]; then systemctl daemon-reload || return 1; fi
        KS_BRIDGE_FIREWALL=1 KS_STACK_ONLY=1 ks_stack_firewall
    fi
}
ks_podman_network_due() {
    local whole=${KS_PENDING_WHOLE:-${KS_PENDING%/*}/whole-pending}
    [[ $KS_STACK_RUNTIME == podman && -s $whole && $(head -n1 "$whole") != docker ]]
}
ks_replace_bridge() {
    local starting_bridge=${1:-}
    local whole=${KS_PENDING_WHOLE:-${KS_PENDING%/*}/whole-pending}
    if [[ -s $whole ]]; then
        if grep -qx '@ra none' "$whole"; then local -a KS_STACK_RA=(none); fi
        if grep -q '^@want true ' "$whole"; then ks_keep_ra; fi
        if [[ $starting_bridge != apply ]]; then ks_bridge_files restore || return 1; fi
    fi
    if ks_podman_network_due; then
        ks_podman_whole || return 1
    elif [[ $KS_STACK_RUNTIME == docker && -s $whole && $(head -n1 "$whole") == docker ]]; then
        ks_docker_ra
        local name
        name=$(awk '$1 == "@want" {print $3; exit}' "$whole")
        if [[ -n $name ]]; then ks_bridge_users "$name" || return 1; fi
        # A failed or inactive oneshot has no ExecStop to run Compose down for us.
        if [[ $starting_bridge == start ]] || ! systemctl -q is-active kiwi-stack.service; then
            docker compose --file "$KS_STACK_DIR/docker-compose.yml" down || return 1
        fi
    fi
}
# shellcheck disable=SC2120  # held and start also pass the notes for host units.
ks_whole_done() {
    rm -f "$KS_PENDING" "$(ks_pending_names)" "$(ks_pending_reloads)" "$(ks_pending_images)" "$(ks_conf_before)" "$@" &&
        rm -f "$(ks_pending_whole)"
}
ks_restart_whole() {
    local whole
    whole=$(ks_pending_whole)
    ks_replace_bridge "${1:-restart}" || return 1
    systemctl restart kiwi-stack.service && ks_bridge_ready "$whole"
}
ks_apply_whole() {
    if ! ks_restart_whole apply; then
        if [[ -s $(ks_pending_whole) ]]; then KS_HELD=1; fi
        ks_or_missing "The stack did not start. Check journalctl -u kiwi-stack."
        [[ ! -s $(ks_pending_whole) ]] || return 0      # (the bridge's change stays noted for the next start)
    fi
    ks_whole_done
}
ks_podman_network_waits() {
    if [[ ${KS_HOLD_RESTARTS:-0} == 1 || -n ${KS_IMAGES_WAITING[*]} || -n ${KS_PULL_MISSING[*]:-} ]] && systemctl -q is-active kiwi-stack.service; then
        KS_HELD=1 KS_WAIT_NETWORK=1
        if [[ -n ${KS_IMAGES_WAITING[*]} || -n ${KS_PULL_MISSING[*]:-} ]]; then
            ks_warn "The network change will wait until the missing images arrive. Apply again to fetch them."
        else
            ks_say "The network change and new services will wait for the update window."
            # Every service is due. As for an individual restart, clear image names that arrived.
            ks_stack_images_now "${KS_STACK_SERVICES[@]}"
            ks_stack_hold "${KS_STACK_SERVICES[@]}" || true
        fi
        KS_HOLD_RESTARTS=1 ks_stack_tls_reload "${KS_STACK_SERVICES[@]}" || true
        return 0
    fi
    return 1
}

ks_stack_unpack() {
    # Everything the generator rendered (compose file, module configs, gw.sh)
    # is root's: root runs the stack and the host units execute some of these
    # files. Data directories — where containers write — belong to the service
    # user, whose uid the containers that drop privileges (PUID, sftp) use.
    # An absolute directory that already exists (a mounted data disk) is left
    # exactly as it is.
    local dd=$KS_STACK_DIR u=$KS_STACK_USER d entry rel mode unit old_rt='' old_dir='' old_services='' svc keep moved=0 gone q
    # Keep stack.env readable by both bash and the older line-oriented readers.
    [[ ${KS_VERSION:-} != *$'\n'* ]] || ks_die "The bundle version must be one line."
    for entry in "$dd" "$u" "$KS_STACK_RUNTIME" "${KS_STACK_PREFIX:-}" "${KS_STACK_VPN_CONTAINER:-}" "${KS_STACK_MESH_SUBNET:-}" \
            "${KS_STACK_MESH_VIA:-}" "${KS_STACK_DNS_IP:-}" "${KS_SEED_ID:-}" "${KS_STACK_AUTO_UPDATE:-}" \
            "${KS_STACK_SERVICES[@]}" "${KS_STACK_READY[@]}" "${KS_STACK_LEASED[@]}" "${KS_STACK_VPN_DEPENDENTS[@]}" \
            "${KS_STACK_UNITS[@]}" "${KS_STACK_FILES[@]}" "${KS_STACK_MODULES[@]}"; do
        [[ $entry != *[\"\$\`\\$'\n']* ]] || ks_die "A stack setting cannot be written safely to stack.env."
    done
    # the disk the stack's own folder lies on, when it is not mounted: what is written there now is hidden once it is, and the
    # machine says it has what it has not. This release's own look at the disks, the installed one may be older
    # (the rest of the text is read too: a reader that stops early makes base64 say "Broken pipe" in the log)
    if gone=$(ks_content kiwi-stack | { bash -s -- mounted --above "$dd" 2>&1; rc=$?; cat >/dev/null; exit "$rc"; }) || [[ $gone != *" is not mounted" ]]; then :; else
        ks_die "${gone#kiwi-stack: }, and the stack lies on it ($dd): nothing of the stack was changed. Mount the disk and apply again"
    fi
    if [[ -f $KS_STACK_ENV ]]; then
        local old_seed
        old_seed=$(ks_env_read STACK_SEED_ID)
        ks_seed_ours
        [[ -z $old_seed || -z ${KS_SEED_ID:-} || $old_seed == "$KS_SEED_ID" ]] \
            || ks_say "the fleet's seed was replaced ($old_seed -> $KS_SEED_ID): the secrets that follow it change now"
        old_rt=$(ks_env_read STACK_RUNTIME)
        old_dir=$(ks_env_read STACK_DIR)
        old_services=$(sed -n 's/^STACK_SERVICES="\(.*\)"$/\1/p' "$KS_STACK_ENV")
        # and those of parts it kept ready (one started by a switch runs until it goes here)
        old_services+=" $(sed -n 's/^STACK_READY="\(.*\)"$/\1/p' "$KS_STACK_ENV")"
        KS_LEASED_BEFORE=$(sed -n 's/^STACK_LEASED="\(.*\)"$/\1/p' "$KS_STACK_ENV")
    fi
    ks_change_on
    # (a part with a standby is new to this runtime: its container is made, and its permission asked for, ks_stack_leased)
    [[ -z $KS_CHANGE ]] || KS_LEASED_BEFORE=''
    # (a change of the runtime: when the new stack is on record, ks_change_done)
    [[ $KS_STACK_RUNTIME != podman || -n $KS_CHANGE ]] || ks_retire_docker
    ks_stack_preflight          # (before the stop: a setting that a part refuses leaves the old stack running)
    if [[ -n $old_rt && ( $old_rt != "$KS_STACK_RUNTIME" || ( -n $old_dir && $old_dir != "$dd" ) ) ]] && [[ -x /usr/local/bin/kiwi-stack ]]; then
        # the installed kiwi-stack still speaks the old runtime and directory: take that stack
        # down before stack.env describes the new one, or both fight for the same ports
        if [[ -n $KS_CHANGE ]]; then
            ks_volumes_plan
            ks_stack_pull       # (while everything runs: without its images the new stack would not start)
            [[ -z ${KS_PULL_MISSING[*]} ]] || ks_die "images of the stack could not be fetched for ${KS_STACK_RUNTIME^}: ${KS_PULL_MISSING[*]}. The stack was not touched: every service runs as before. Apply again when their registry answers"
            KS_ASKED+=("${KS_STACK_IMAGES[@]}")
            ks_volumes_room
        fi
        ks_stack_backup_first "$old_rt" "${old_dir:-$dd}"
        ks_say "the stack moves from $old_rt in $old_dir to $KS_STACK_RUNTIME in $dd — stopping the old stack first"
        if [[ -n $KS_CHANGE ]]; then
            ks_change_stop
            ks_volumes_copy
            ks_change_keep
        else /usr/local/bin/kiwi-stack stop || ks_warn "the old stack did not stop cleanly — check with podman ps / docker ps"; fi
        old_services='' moved=1
    fi
    (( moved )) || ks_stack_backup_first
    ks_stack_remember
    local KS_COMPOSE_IPV6=0
    ks_note_bridge
    if [[ $KS_STACK_RUNTIME == podman && -n $old_services ]]; then
        # a container whose module left the stack: its quadlet goes below, the running
        # unit would stay (a target does not stop what merely wants it)
        for svc in $old_services; do
            keep=0
            for u in "${KS_STACK_SERVICES[@]}" "${KS_STACK_READY[@]}"; do [[ $u == "$svc" ]] && keep=1; done
            (( keep )) && continue
            [[ $svc =~ ^[A-Za-z0-9_.-]+$ ]] || continue
            ks_say "stopping $svc — no module runs it any more"
            systemctl stop "$svc.service" 2>/dev/null || true
            podman rm -f "$svc" >/dev/null 2>&1 || true
            # a service that ended with an error on its way out would stay listed as failed,
            # though its unit is gone: nothing is wrong with the machine
            systemctl reset-failed "$svc.service" 2>/dev/null || true
        done
    fi
    u=$KS_STACK_USER
    install -d -m 0755 "$dd"
    chown root:root "$dd"
    ks_stack_folders "$dd" "$u"
    ks_stack_names before       # (a Pi-hole that answers from the zone: its view before its names file loses the records)
    for entry in "${KS_STACK_FILES[@]}"; do
        ks_change_late "${entry%:*}" || ks_stack_file "$entry"
    done
    # (a change of the runtime: what only the old stack has goes when the new one is on record, ks_change_done)
    [[ -n $KS_CHANGE ]] || ks_stack_drop_old "$dd"
    for unit in "${KS_STACK_UNITS[@]}"; do
        # (a part's own calendar timer, the backup's or the VPN client's, does not start at once for another time either)
        if [[ $unit == *.timer ]] && ks_content "unit/$unit" | grep -i '^OnCalendar=' >/dev/null; then ks_content "unit/$unit" | ks_timer "$unit"
        else ks_file "unit/$unit" "$KS_SYSTEMD_DIR/$unit" 0644; fi
    done
    if [[ $KS_STACK_RUNTIME == podman ]]; then
        # the quadlets: every unit this tool wrote before goes first, so a module
        # that left the stack takes its container with it
        local netname
        declare -A old_net=() old_text=()
        install -d -m 0755 /etc/containers/systemd
        # a .network quadlet only creates its network when it is missing: remember what
        # the installed ones said, so a changed one gets its network recreated below
        for q in /etc/containers/systemd/*.network; do
            [[ -f $q ]] || continue
            old_net[$(basename "$q")]=$(sha256sum < "$q")
            old_text[${q##*/}]=$(<"$q")
        done
        # written first: one that is as it was stays untouched, and systemd need not read its units
        # again for it. (Until 0.9.42 every quadlet was removed and written anew with each apply.)
        for q in "${KS_STACK_QUADLETS[@]}"; do
            case $q in
                *.target) ks_file "quadlet/$q" "$KS_SYSTEMD_DIR/$q" 0644 ;;
                *)        ks_file "quadlet/$q" "/etc/containers/systemd/$q" 0600 ;;
            esac
        done
        # then every unit this tool wrote before and no module has any more goes, so a module that
        # left the stack takes its container with it. One file at a time: on a fresh machine the
        # globs match nothing, and a grep over the literal patterns exits 2, which pipefail turned
        # into a failed apply
        for q in /etc/containers/systemd/*.container /etc/containers/systemd/*.network; do
            [[ -f $q ]] && grep -qsF '# kiwi-server stack' "$q" || continue
            [[ " ${KS_STACK_QUADLETS[*]} " == *" ${q##*/} "* ]] && continue
            rm -f "$q"; KS_RELOAD_DUE=1
        done
        for q in "${KS_STACK_QUADLETS[@]}"; do
            [[ $q == *.network ]] || continue
            netname=$(sed -n 's/^NetworkName=//p' "/etc/containers/systemd/$q")
            [[ -n $netname ]] || continue
            local changed=0 before=${old_text[$q]:-} after
            after=$(<"/etc/containers/systemd/$q")
            if [[ -n ${old_net[$q]:-} && ${old_net[$q]} != "$(sha256sum < "/etc/containers/systemd/$q")" ]]; then changed=1; fi
            if ks_network_ipv6 "$after" || ks_network_ipv6 "$before"; then
                if ks_podman_network_due; then continue; fi
            elif (( changed )) && podman network exists "$netname" 2>/dev/null; then
                ks_podman_remove_network "$netname" -f
            fi
            ks_podman_network_unit "$q" "$netname"
        done
    fi
    if [[ $KS_STACK_RUNTIME == podman && -z $KS_CHANGE ]]; then ks_resolved_restore; fi
    ks_stack_compare
    ks_stack_note_pending
    local files=() entry
    for entry in "${KS_STACK_FILES[@]}"; do files+=("${entry%:*}"); done
    install -d -m 0755 /etc/kiwi-server
    [[ -z $KS_CHANGE ]] || ks_volumes_switch
    # (first the whole text: a step of it that fails must not leave half a stack.env)
    entry=$(
        echo "# written by kiwi-server $KS_VERSION — read by /usr/local/bin/kiwi-stack"
        ks_env_scalar STACK_DIR "$dd"
        ks_env_scalar STACK_USER "$u"
        ks_env_scalar STACK_RUNTIME "$KS_STACK_RUNTIME"
        echo "STACK_SERVICES=\"${KS_STACK_SERVICES[*]}\""
        echo "STACK_READY=\"${KS_STACK_READY[*]:-}\""
        echo "STACK_LEASED=\"${KS_STACK_LEASED[*]:-}\""
        ks_env_scalar STACK_PREFIX "$KS_STACK_PREFIX"
        ks_env_scalar STACK_VPN_CONTAINER "$KS_STACK_VPN_CONTAINER"
        echo "STACK_VPN_DEPENDENTS=\"${KS_STACK_VPN_DEPENDENTS[*]}\""
        ks_env_scalar STACK_MESH_SUBNET "$KS_STACK_MESH_SUBNET"
        ks_env_scalar STACK_MESH_VIA "$KS_STACK_MESH_VIA"
        ks_env_scalar STACK_DNS_IP "${KS_STACK_DNS_IP:-}"
        echo "STACK_UNITS=\"${KS_STACK_UNITS[*]}\""
        echo "STACK_FILES=\"${files[*]}\""
        echo "STACK_MODULES=\"${KS_STACK_MODULES[*]}\""
        echo "STACK_APPS=\"$(ks_stack_app_lists)\""
        ks_env_scalar STACK_SEED_ID "${KS_SEED_ID:-}"
        ks_env_scalar STACK_AUTO_UPDATE "${KS_STACK_AUTO_UPDATE:-registry}"
        echo "STACK_IMAGES=\"$(ks_stack_image_names)\""
        echo "STACK_NAMES_VIEW=\"$(ks_stack_names_view)\""
        if [[ -n ${KS_STACK_NAMES_ASK:-} ]]; then echo "STACK_NAMES_ASK=\"$(ks_stack_names_ask)\""; fi
    )
    if [[ $KS_CHANGE == podman ]]; then systemctl enable docker.socket docker.service 2>/dev/null || true; fi
    ks_write "$KS_STACK_ENV" 0644 <<<"$entry"
    [[ -z $KS_CHANGE ]] || ks_change_done
    # (also those of an apply to podman that broke off and was not made again)
    if [[ $KS_STACK_RUNTIME == docker ]]; then ks_quadlets_drop; fi
    ks_volumes_said
    ks_stack_names after
}

# What is each app's, for stack.env (ks_stack_keep_app). An entry with other characters is left out: stack.env is read by bash.
ks_stack_app_lists() {
    local e named=()
    for e in "${KS_STACK_APPS[@]}"; do
        if [[ $e =~ ^[A-Za-z0-9._/@\ -]+(\|[A-Za-z0-9._/@\ -]*){3}$ ]]; then named+=("$e"); fi
    done
    (IFS=';'; printf '%s' "${named[*]}")
}

# Every image name of the stack (its containers', and those its scripts run), for stack.env: kiwi-stack old-images keeps
# the images they point at, and takes their repositories for the stack's own. One that is no image name is left out:
# stack.env is read by bash.
ks_stack_image_names() {
    local i named=()
    for i in "${KS_STACK_IMAGES[@]}"; do
        if [[ $i =~ ^[A-Za-z0-9._/:@-]+$ ]]; then named+=("$i"); fi
    done
    printf '%s' "${named[*]}"
}

# How this machine answers the network's names from its zone (ks_names_write; kiwi-server sets it for a master and a
# site's gateway once its machine agent holds the zone): "master NAME" or "one", for stack.env, where `kiwi-stack names`
# reads it. One with other characters is left out: stack.env is read by bash.
ks_stack_names_view() {
    local v=${KS_STACK_NAMES_VIEW:-}
    if [[ $v =~ ^[A-Za-z0-9./\ -]*$ ]]; then printf '%s' "$v"
    else ks_warn "KS_STACK_NAMES_VIEW is not one kiwi-stack takes: left out (the names answer as before)"; fi
}

# ---- the network's names (kiwi-server's docs/design/names.md and one-address.md) --------------------------------------
# A master's or a site gateway's Pi-hole answers the network's names from the zone kiwi-server's machine agent keeps
# (kiwi-server's zone.py has its format), not from records in its rendered files: its view of the zone, as "ADDRESS
# NAME" lines in a file of the names folder dnsmasq reads (hostsdir: read again within a second, nothing restarts).
# Every name has one address, the same wherever it is asked: the column of the network's first master.
# The view (KS_STACK_NAMES_VIEW, STACK_NAMES_VIEW in stack.env):
#   one                  a site's gateway: every name at its one address
#   master NAME          a master (a standby names the master it stands by for): the same. A master that is not the
#                        first one has a range for phones with the plain WireGuard app, which is its own column: it
#                        answers both addresses of a name, and its dnsmasq gives a question the one of the range it
#                        came in on (kiwi-modules: vpn-server's phones_subnet, dns's localise-queries)
# Without one nothing, and a view written before goes: dnsmasq never has the zone's address and another for a name.
# `kiwi-stack names` runs it with every report of the agent, an apply before and after its files (ks_stack_names).
KS_NAMES_ZONE=${KS_NAMES_ZONE:-/var/lib/kiwi-server/engine/names/zone.tsv}
ks_names_view() {  # ZONE [MASTER]: the names at their addresses in MASTER's column (without one: the first master's),
    # unsorted; fails on a zone of another format. One address per family for a name, its last line's, as kiwi-server reads a zone:
    # two lines for one name (a machine's and a dns.extra_records one) gave dnsmasq both (backlog 4, 18 Dec 2026)
    awk -F'\t' -v as="${2:-}" '
        NR == 1 {                               # kiwi-zone FORMAT DOMAIN MASTER...: the column of master AS
            if ($1 != "kiwi-zone" || $2 != "1") { bad = 1; exit }
            col = 6
            for (i = 4; i <= NF; i++) if (as != "" && $i == as) { col = i + 2; break }
            next
        }
        $1 != "A" && $1 != "AAAA" { next }      # A NAME - - FLAGS ADDRESS...
        { if ($col ~ /^[0-9A-Fa-f:.]+$/ && $2 ~ /^[A-Za-z0-9_.-]+$/) at[$1, $2] = $col " " $2 }
        END {
            if (bad || NR == 0) exit 1
            for (n in at) print at[n]
        }
    ' "$1"
}
ks_names_write() { # VIEW DIR [ZONE]: DIR/zone.hosts as VIEW has it; says what changed. 1: it could not (nothing touched)
    local view=$1 dir=$2 zone=${3:-$KS_NAMES_ZONE} out=$2/zone.hosts as='' kind='' got own tmp n said='' leaving=''
    local -a w=()
    read -r -a w <<<"$view" || true
    case ${w[0]:-} in
        '')      if [[ -e $out ]]; then
                     rm -f "$out"; ks_names_reread "$out"; echo "the network's names: this machine no longer answers from the zone"
                 fi
                 return 0 ;;
        one)     if [[ ${#w[@]} == 1 ]]; then kind=one; fi ;;
        master)  if [[ ${#w[@]} == 2 && ${w[1]} =~ ^[A-Za-z0-9][A-Za-z0-9-]*$ ]]; then kind=master as=${w[1]}; fi ;;
    esac
    if [[ -z $kind ]]; then
        echo "kiwi-stack: STACK_NAMES_VIEW is not one this kiwi-stack knows: $view" >&2; return 1
    fi
    [[ -d $dir ]] || { echo "kiwi-stack: this machine has no names folder of a dns part ($dir)" >&2; return 1; }
    [[ -s $zone ]] || { echo "kiwi-stack: no zone on this machine yet ($zone): its Pi-hole answers the network's names once its agent has one" >&2; return 1; }
    if [[ $kind == master ]] && ks_leaving; then
        # it stops in a moment: every name as the other master has it, for whoever asks here meanwhile
        as=$(< "$KS_LEAVING"); leaving=$(ks_zone_domain "$zone"); said=", as $as has them"
        got=$(ks_names_view "$zone" "$as") || { echo "kiwi-stack: $zone is not a zone this kiwi-stack reads" >&2; return 1; }
    else
        got=$(ks_names_view "$zone") || { echo "kiwi-stack: $zone is not a zone this kiwi-stack reads" >&2; return 1; }
        if [[ $kind == master ]]; then
            own=$(ks_names_view "$zone" "$as") || own=$got
            if [[ $own != "$got" ]]; then
                got=$(printf '%s\n%s\n' "$got" "$own"); said=", and at their places in $as's range for phones"
            fi
        fi
    fi
    got=$(printf '%s\n' "$got" | LC_ALL=C sort -u)
    # (beside it, with a dot: dnsmasq reads every other file of its folder; one of its own: the agent and an apply may
    # write at the same moment)
    tmp=$(mktemp "$dir/.zone.hosts.XXXXXX") || { echo "kiwi-stack: $dir cannot be written" >&2; return 1; }
    {
        echo "# kiwi-stack names: this machine's view of the network's zone$said"
        if [[ -n $got ]]; then printf '%s\n' "$got"; fi
        if [[ -n $leaving ]]; then echo "$KS_LEAVING_ADDRESS $KS_LEAVING_NAME.$leaving"; fi
    } > "$tmp"
    chmod 0644 "$tmp"
    if [[ -f $out && $(< "$tmp") == "$(< "$out")" ]]; then rm -f "$tmp"; return 0; fi        # (as it was: left alone)
    sync -- "$tmp" 2>/dev/null || true
    mv -f -- "$tmp" "$out"
    ks_names_reread "$out"
    n=$(printf '%s\n' "$got" | awk 'NF {print $2}' | sort -u | grep -c . || true)
    echo "the network's names: $n answered here from the zone$said"
}
# dnsmasq keeps a name that two of its hosts files have at one address once, as the file it read first (cache.c,
# add_hosts_entry). A change of that file takes the name away, and the other file is not read again (inotify.c): a
# Pi-hole whose records moved from its names file to the zone's view, or back, answered none of the network's names
# until it restarted (the simulated network, 25 Dec 2026: "flushed 22 names read from kiwi.hosts"). So once one of its
# names files changed, every other one is put in its place again, which dnsmasq reads anew: what any of them holds
# is answered. FILE: the one that changed (it may be gone)
ks_names_reread() {
    local p=${1%/*} f tmp
    p=${p%/*}
    for f in "$p"/names/* "$p"/moving/*; do
        [[ -f $f && ! -L $f && $f != "$1" ]] || continue
        tmp=$(mktemp "${f%/*}/.${f##*/}.XXXXXX") || return 1
        cp -p -- "$f" "$tmp" && ks_replace "$tmp" "$f" || { rm -f -- "$tmp"; return 1; }
    done
}
# ---- a master that stops on purpose says so first ---------------------------------------------------------------------
# With two masters in use the other one carries everyone, once they know (the owner, 19 Dec 2026: "works seamlessly in the
# background without the user getting wind of it"). Before the VPN server or the DNS of a master stops (a restart of the
# machine, an update, an apply), its Pi-hole answers every name with the address in the other master's range, and
# KS_LEAVING_NAME.DOMAIN for whoever asks, which is who gets no answer to a ping: a desktop's agent moves its Internet as well. An answer is kept for 30 s
# (local-ttl), so it stops after 35. Everybody who asks for names is served by that, a phone with any WireGuard app too.
# Nothing of it with one master, or while nobody is connected. A mark older than half an hour counts no more (what set
# it was cut off): the next report of the agent writes the usual view again.
KS_LEAVING=${KS_LEAVING:-/run/kiwi-stack/leaving}       # the other master's name
KS_LEAVING_NAME=_kiwi-leaving
KS_LEAVING_ADDRESS=192.0.2.1                            # (an address for documentation: that the name answers is what counts)
ks_leaving() { [[ -s $KS_LEAVING && $(( $(date +%s) - $(stat -c %Y "$KS_LEAVING" 2>/dev/null || echo 0) )) -lt 1800 ]]; }
ks_zone_domain() { awk -F'\t' 'NR == 1 && $1 == "kiwi-zone" && $2 == "1" && $3 ~ /^[A-Za-z0-9.-]+$/ {print $3; exit}' "$1" 2>/dev/null; }
ks_leave_to() { # VIEW: the other master in use, for a master; nothing for any other machine, or with one master
    local -a w=()
    read -r -a w <<<"$1" || true
    [[ ${w[0]:-} == master && ${#w[@]} == 2 && -s $KS_NAMES_ZONE ]] || return 0
    awk -F'\t' -v me="${w[1]}" 'NR == 1 && $1 == "kiwi-zone" && $2 == "1" {
        for (i = 4; i <= NF; i++) if ($i != me && $i ~ /^[A-Za-z0-9][A-Za-z0-9-]*$/) { print $i; exit } }' "$KS_NAMES_ZONE"
}
ks_leave_heard() { # RUNTIME CONTAINER: somebody shook hands with its VPN server in the last three minutes
    "$1" exec "$2" wg show all latest-handshakes 2>/dev/null \
        | awk -v now="$(date +%s)" '$NF > now - 180 {f = 1} END {exit !f}'
}
ks_leave_ping() { # RUNTIME CONTAINER off|on: whether the master's VPN address answers a ping. Every machine sends one every
    # few seconds anyway, and asks the DNS server only when none comes back: a question each time would fill Pi-hole's log,
    # which keeps 91 days (48 MB for each machine, on a master in RAM too; 22 Dec 2026)
    local pid v=0
    [[ $3 == on ]] || v=1
    pid=$("$1" inspect -f '{{.State.Pid}}' "$2" 2>/dev/null) && [[ $pid =~ ^[1-9][0-9]*$ ]] || return 0
    nsenter -t "$pid" -n sh -c "echo $v > /proc/sys/net/ipv4/icmp_echo_ignore_all" 2>/dev/null || true
}
ks_leave() { # RUNTIME PREFIX DIR VIEW: says it and waits. Never keeps what it goes before from happening
    local to dir=$3/$2-pihole/names
    if ks_leaving; then return 0; fi                    # (said already: the stop of a restart, the stack's after it)
    to=$(ks_leave_to "$4") || return 0
    if [[ -z $to || ! -d $dir ]] || ! ks_leave_heard "$1" "$2-vpn-server"; then return 0; fi
    mkdir -p "${KS_LEAVING%/*}" && printf '%s\n' "$to" > "$KS_LEAVING" || return 0
    if ! ks_names_write "$4" "$dir" >/dev/null 2>&1; then rm -f "$KS_LEAVING"; return 0; fi
    ks_leave_ping "$1" "$2-vpn-server" off
    echo "this master stops in ${KS_LEAVE_WAIT:-35} s: its names lead to $to until it is back"
    sleep "${KS_LEAVE_WAIT:-35}"
}
ks_stay() { # PREFIX DIR VIEW RUNTIME: it is back, or about to start: the usual view (a restart of the machine leaves the other one on its disk)
    local dir=$2/$1-pihole/names
    if [[ ! -e $KS_LEAVING ]] && ! grep -qs "^$KS_LEAVING_ADDRESS " "$dir/zone.hosts"; then return 0; fi
    rm -f "$KS_LEAVING"
    ks_names_write "$3" "$dir" >/dev/null 2>&1 || true
    ks_leave_ping "$4" "$1-vpn-server" on       # (a container started since answers already)
}
ks_stack_leave() { # SERVICE...: during an apply, when one of these is what the network leans on
    local s
    for s in "$@"; do
        case $s in "$KS_STACK_PREFIX-vpn-server"|"$KS_STACK_PREFIX-pihole")
            ks_leave "$KS_STACK_RUNTIME" "$KS_STACK_PREFIX" "$KS_STACK_DIR" "$(ks_stack_names_view 2>/dev/null)"
            return 0 ;;
        esac
    done
}
ks_stack_stay() { ks_stay "$KS_STACK_PREFIX" "$KS_STACK_DIR" "$(ks_stack_names_view 2>/dev/null)" "$KS_STACK_RUNTIME"; }

# During an apply (ks_stack_unpack): before its files when this machine answers from the zone, so that its Pi-hole has
# the view before its names file goes without the records (for a moment both, with the same addresses: never none, as
# each write has dnsmasq read the other file again, ks_names_reread); after them always, so that a view it no longer
# answers from goes once the records are back. Never stops an apply.
ks_stack_names() { # before|after
    local view dir=$KS_STACK_DIR/${KS_STACK_PREFIX}-pihole/names said
    view=$(ks_stack_names_view 2>/dev/null)
    if [[ -z $view ]] && { [[ $1 == before ]] || [[ ! -e $dir/zone.hosts ]]; }; then return 0; fi
    if [[ $1 == before && ! -s $KS_NAMES_ZONE ]]; then return 0; fi
    if said=$(ks_names_write "$view" "$dir" 2>&1); then
        if [[ -n $said ]]; then ks_say "$said"; fi
    else
        if [[ -z $said ]]; then said="the network's names: no view of the zone written"; fi
        ks_warn "$said"
    fi
    return 0
}

ks_docker_profile() { # PROFILE SERVICE...
    local flags=()
    if [[ ${KS_HOLD_RESTARTS:-0} == 1 || ${KS_HELD:-0} == 1 || -n ${KS_IMAGES_WAITING[*]} ]]; then flags+=(--no-recreate); fi
    docker compose --file "$KS_STACK_DIR/docker-compose.yml" --profile "$1" up --no-start "${flags[@]}" "${@:2}" >/dev/null 2>&1
}
KS_LEASED_BEFORE=''        # the parts that ran by a permission before this apply (ks_stack_unpack reads stack.env)
ks_stack_leased() {  # WHOLE CHANGED...   the parts of this machine that have a standby: they run by their permission
    # docker gets their containers made with what this apply changed (a profile no `up` starts);
    # then the permissions decide at once what runs (kiwi-lease tick), not at its next round.
    # Only when something of them is another: one of them is among what this apply restarted (CHANGED), the list of
    # them is another one, or the stack started from nothing (WHOLE 1). Until 0.9.86 every apply threw away what
    # kiwi-lease knew and asked every voter again; its timer goes on asking them. The timer does not look whether a part it
    # noted as running still runs: one that stopped together with the container whose network it uses would stay down (no
    # part with a standby can today)
    [[ -n ${KS_STACK_LEASED[*]:-} ]] || return 0
    local whole=${1:-1} s again=0 lease=${KS_LEASE_BIN:-/usr/local/sbin/kiwi-lease}
    shift || true
    if (( whole )) || [[ ${KS_LEASED_BEFORE:-} != "${KS_STACK_LEASED[*]}" ]]; then again=1; fi
    for s in "$@"; do
        if [[ " ${KS_STACK_LEASED[*]} " == *" $s "* ]]; then again=1; fi
    done
    (( again )) || return 0
    if [[ $KS_STACK_RUNTIME == docker ]]; then
        ks_docker_profile kiwi-leased "${KS_STACK_LEASED[@]}" \
            || ks_warn "the parts that run by a permission could not be made (${KS_STACK_LEASED[*]})"
    fi
    if [[ -x $lease ]]; then
        rm -f "${KS_LEASE_RUN:-/run/kiwi-lease}"/state-*          # asked again: what runs now and what may
        "$lease" tick || true
    fi
    ks_say "run by their permission (kiwi-lease show): ${KS_STACK_LEASED[*]}"
    return 0
}

ks_stack_ready() {   # the parts kept ready for another machine: made here, not started
    # Their images were pulled with the others. A quadlet without [Install] is all podman needs;
    # docker gets the containers made (a profile no `up` starts). `kiwi-stack ready start` (a switch)
    # starts them.
    [[ -n ${KS_STACK_READY[*]:-} ]] || return 0
    # One that runs is one this machine ran as its own until now (a switch moved the part away while
    # it was gone): it stops, before the standby's fetch writes under it. Its part runs elsewhere.
    local svc
    for svc in "${KS_STACK_READY[@]}"; do
        if [[ $KS_STACK_RUNTIME == podman ]] && systemctl -q is-active "$svc.service" 2>/dev/null; then
            systemctl stop "$svc.service" && ks_say "$svc stopped: its part runs on another machine now, this one keeps it ready"
        elif [[ $KS_STACK_RUNTIME == docker ]] && [[ $(docker inspect -f '{{.State.Running}}' "$svc" 2>/dev/null) == true ]]; then
            docker stop "$svc" >/dev/null && ks_say "$svc stopped: its part runs on another machine now, this one keeps it ready"
        fi
    done
    if [[ $KS_STACK_RUNTIME == docker ]]; then
        ks_docker_profile kiwi-ready "${KS_STACK_READY[@]}" \
            || ks_warn "the parts kept ready here could not be made (${KS_STACK_READY[*]}): a switch makes them then"
    fi
    ks_say "kept ready for another machine, not started: ${KS_STACK_READY[*]}"
    return 0
}

ks_image_here() { # IMAGE
    if [[ $KS_STACK_RUNTIME == podman ]]; then
        podman image exists "$1" 2>/dev/null
    else
        docker image inspect "$1" >/dev/null 2>&1
    fi
}

ks_same_repo() { # IMAGE IMAGE   — the same software, another tag or digest of it (nginx:1 and nginx:1-alpine)
    local a=${1%%@*} b=${2%%@*}
    [[ ${a##*/} != *:* ]] || a=${a%:*}
    [[ ${b##*/} != *:* ]] || b=${b%:*}
    [[ -n $a && $a == "$b" ]]
}

ks_docker_earlier() { # IMAGE: every service that would use the tag must already have the same image.
    local svc id ref have='' who=() pending=${KS_PENDING%/*}/pull-pending
    [[ $1 != *@* && -z ${KS_CHANGE:-} ]] || return 1
    for svc in "${KS_STACK_SERVICES[@]}" "${KS_STACK_READY[@]}"; do
        [[ $(ks_app_unit here docker "$KS_STACK_DIR" "$svc" | ks_unit_image) == "$1" ]] || continue
        read -r id ref < <(docker container inspect -f '{{.Image}} {{.Config.Image}}' "$svc" 2>/dev/null) || return 1
        [[ -n $id && ( -z $have || $have == "$id" ) ]] && ks_same_repo "$ref" "$1" || return 1
        have=$id; who+=("$svc")
    done
    [[ -n $have ]] && ! ks_image_here "$1" || return 1
    # A full disk or power cut must not leave the temporary tag looking like a successful pull.
    if ! grep -qsxF -- "$1" "$pending"; then
        { if [[ -f $pending ]]; then cat -- "$pending" || return 1; fi; printf '%s\n' "$1"; } > "$pending.tmp" &&
            ks_replace "$pending.tmp" "$pending" || return 1
    fi
    docker tag "$have" "$1" >/dev/null 2>&1 || return 1
    ks_warn "Docker could not pull $1. These services will keep their earlier image until the next apply: ${who[*]}."
}
ks_earlier_image() { # IMAGE   — it cannot be pulled, and no copy is here: what needs it goes on with the image it has
    # The quadlet names the new image already, so its next start would fail and leave the app down, on a machine that
    # has the one it ran on until now. Only another tag of the same software; the next apply asks for the real one.
    local img=$1 name id ref have='' who=() refs=()
    if [[ $KS_STACK_RUNTIME == docker ]]; then ks_docker_earlier "$img"; return; fi
    [[ $KS_STACK_RUNTIME == podman ]] || return 1
    while read -r name id ref; do
        [[ -n $id && " ${KS_STACK_SERVICES[*]} " == *" $name "* ]] || continue
        [[ $(sed -n 's/^Image=//p' "${KS_QUADLET_DIR:-/etc/containers/systemd}/$name.container" 2>/dev/null | head -n 1) == "$img" ]] || continue
        ks_same_repo "$ref" "$img" || continue
        # two that ran different versions (redis 7 and 8, both to go to 8.2): one name cannot be both, and the older one
        # may not read the newer one's data (a review, 20 Dec 2026)
        [[ -z $have || $have == "$id" ]] || return 1
        have=$id; who+=("$name"); refs+=("$ref")
    done < <(podman ps -a --format '{{.Names}} {{.ImageID}} {{.Image}}' 2>/dev/null)
    [[ -n $have ]] && podman tag "$have" "$img" >/dev/null 2>&1 || return 1
    for name in "${!who[@]}"; do ks_warn "cannot pull $img: ${who[$name]} goes on with the image it has (${refs[$name]})"; done
    return 0
}

# The sizes in an index are those of the manifests, not the images. Count every layer of the image
# for this machine. Without its sizes (or a reader for them) the only copy stays here.
ks_image_bytes() { # IMAGE MANIFEST
    local ref=${1%%@*} manifest=$2 arch='' bytes
    if [[ $manifest == *'"manifests"'* ]]; then
        arch=$(podman info --format '{{.Host.Arch}}' 2>/dev/null) || return 1
        [[ ${ref##*/} != *:* ]] || ref=${ref%:*}
    fi
    while :; do
        bytes=$(python3 -I -c '
import json, sys
m = json.load(sys.stdin)
if "manifests" in m:
    digest, = (i["digest"] for i in m["manifests"] if i.get("platform", {}).get("os") == "linux" and i["platform"]["architecture"] == sys.argv[1])
    print(digest)
else:
    layers = m["layers"]
    sizes = [item["size"] for item in layers + ([m["config"]] if "config" in m else [])]
    if layers and all(type(n) is int and n > 0 for n in sizes):
        print(sum(sizes))
' "$arch" 2>/dev/null <<<"$manifest") || return 1
        if [[ $bytes =~ ^[1-9][0-9]{0,17}$ ]]; then echo "$bytes"; return 0; fi
        [[ -n $arch && $bytes =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
        manifest=$(podman manifest inspect "$ref@$bytes" 2>/dev/null </dev/null) || return 1
        arch=''
    done
}

ks_stack_make_room() { # WANT...   — on a nearly full disk, room for images this machine lacks
    # A changed image is pulled while the container still holds the old one: on a master in RAM
    # (crumble, 19 Nov 2026: 55 MB free) the pull fails. An ordinary app can stop for the pull
    # if its image stays under another name or the new one fits once the old one goes.
    (( $# )) || return 0
    local root use names id name img want free size old prefix=${KS_STACK_PREFIX:-} manifest need kept rc
    case $KS_STACK_RUNTIME in
        docker) root=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null) || return 0
                [[ $root == /* ]] || return 0 ;;
        podman) root=$(podman info --format '{{.Store.GraphRoot}}' 2>/dev/null) || return 0 ;;
        *) return 0 ;;
    esac
    use=$(df --output=pcent "$root" 2>/dev/null | tail -1 | tr -dc 0-9) || return 0
    (( ${use:-0} >= ${KS_ROOM_AT:-85} )) || return 0
    names=" ${KS_STACK_SERVICES[*]} "
    while read -r name id; do
        id=${id#sha256:}
        [[ -n $name && -n $id && $names == *" $name "* && " ${KS_KEPT[*]} " != *" $name "* ]] || continue
        want=$(ks_app_unit here "$KS_STACK_RUNTIME" "${KS_STACK_DIR:-}" "$name" | ks_unit_image)
        [[ -n $want && " $* " == *" $want "* ]] || continue
        # pulled for another container a moment ago. Not where the name leads to the image it runs because the last try had no room
        if ks_image_here "$want" 2>/dev/null && ! { ks_retry_image "$want" && [[ $(ks_image_id "$KS_STACK_RUNTIME" "$want") == "$id"* ]]; }; then continue; fi
        # the new one is about as big as the old one: half as much again and 200 MB free is room for both
        free=$(df --output=avail -B1 "$root" 2>/dev/null | awk 'END {print $1}') || free=''
        size=$("$KS_STACK_RUNTIME" image inspect --format '{{.Size}}' "$id" 2>/dev/null) || size=''
        [[ $size =~ ^[1-9][0-9]{0,17}$ ]] || size=''
        # Without a size estimate, keep Docker's rollback images unless a pull actually runs out of space.
        if [[ $KS_STACK_RUNTIME == docker && ( -z $size || ! $free =~ ^(0|[1-9][0-9]{0,17})$ ) ]]; then continue; fi
        if [[ -n $size && $free =~ ^[1-9][0-9]{0,17}$ ]] && (( free > size * 3 / 2 + 200000000 )); then continue; fi
        if ! manifest=$("$KS_STACK_RUNTIME" manifest inspect "$want" 2>/dev/null </dev/null); then
            if [[ $KS_STACK_RUNTIME == docker ]]; then
                ks_warn "The disk is ${use}% full. The registry did not answer for $want. $name keeps its current image."
            else ks_warn "the disk is ${use}% full, and the registry does not answer for $want: $name keeps the image it has"; fi
            continue
        fi
        # first what no container runs: the stack's old images, and the earlier ones kept for a go-back by hand
        /usr/local/bin/kiwi-stack old-images room </dev/null || true
        # Removing a Docker container for room would discard its writable layer.
        [[ $KS_STACK_RUNTIME != docker ]] || return 0
        free=$(df --output=avail -B1 "$root" 2>/dev/null | awk 'END {print $1}') || free=''
        [[ $free == 0 || $free =~ ^[1-9][0-9]{0,17}$ ]] || free=''
        if [[ -n $size && -n $free ]] && (( free > size * 3 / 2 + 200000000 )); then continue; fi
        # What the pull itself goes through (its VPN, its names) or the way in to it: stopped, the new image and the old one
        # may both be out of reach, and the machine with them. The stack's proxy can be the way to the control page.
        case $name in
            "$prefix-vpn-server"|"$prefix-vpn-client"|"$prefix-pihole"|"$prefix-dns-up"|"$prefix-fed-link"|"$prefix-fed-dns"|"$prefix-control"|"$prefix-control-public"|"$prefix-nginx"|"${KS_STACK_VPN_CONTAINER:-}")
                ks_warn "the disk is ${use}% full: $name keeps its image until $want is here"
                continue ;;
        esac
        [[ ${KS_HOLD_RESTARTS:-0} != 1 ]] || continue
        # Another tag the stack still needs stays here, even if the registry has forgotten the old digest.
        kept=''
        for img in "${KS_STACK_IMAGES[@]}"; do
            if [[ $img != "$want" && $(ks_image_id podman "$img") == "$id" ]]; then kept=$img; break; fi
        done
        # (packed as they travel; unpacked and beside the download they take up to three times that)
        need=$(ks_image_bytes "$want" "$manifest") && need=$((need * 3)) || need=''
        if [[ -n $free && -n $need ]] && (( free >= need )); then continue; fi
        old=$(podman image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' "$id" 2>/dev/null || true)
        if [[ -n $kept ]]; then         # (its image stays for that one: stopped, it would give no room)
            ks_warn "the disk is ${use}% full: $name keeps its image until there is room for $want"
            continue
        else
            if [[ -z $old ]]; then      # (an image made here: no registry could give it back)
                ks_warn "the disk is ${use}% full, and $name runs on an image no registry has: it keeps it, and $want has no room"
                continue
            fi
            if [[ -z $need || -z $free || -z $size ]] || (( free + size < need )); then
                ks_warn "$name keeps its image: there may not be room for $want even after removing it"
                continue
            fi
        fi
        ks_say "the disk is ${use}% full: $name stops to make room for $want"
        # its unit first, so that systemd does not bring it back on the old image meanwhile
        systemctl stop "$name.service" >/dev/null 2>&1 || podman stop -t 20 "$name" >/dev/null 2>&1 || continue
        podman rm -f "$name" >/dev/null 2>&1 || true
        podman rmi "$id" >/dev/null 2>&1 || true
        # Asked here already: the ordinary pull must not turn a success into a failure if the registry goes away.
        ks_pull_mark "$want"
        rc=0; podman pull -q "$want" >/dev/null 2>&1 </dev/null || rc=1
        ks_pulled "$rc" "$want" || rc=1
        if (( ! rc )); then KS_PULL_RESULT[$want]=new; continue; fi
        # back to the one it had: still here where another container uses it, else from the registry
        if podman tag "$id" "$want" >/dev/null 2>&1; then
            ks_warn "cannot pull $want: $name runs on its earlier image again"
            continue
        fi
        # (room for it: the stack's own old images, which go while a container is not well on a disk this full)
        /usr/local/bin/kiwi-stack old-images quiet >/dev/null 2>&1 </dev/null || true
        # (written down like every other pull: after a power cut here no app starts on half an image)
        ks_pull_mark "$old"
        rc=0; podman pull -q "$old" >/dev/null 2>&1 </dev/null || rc=1
        ks_pulled "$rc" "$old" || rc=1
        if (( ! rc )) && podman tag "$old" "$want" >/dev/null 2>&1; then
            ks_warn "cannot pull $want: $name runs on its earlier image again"
        fi
    done < <(if [[ $KS_STACK_RUNTIME == docker ]]; then
        for name in "${KS_STACK_SERVICES[@]}"; do
            id=$(docker container inspect -f '{{.Image}}' "$name" 2>/dev/null) && echo "$name $id"
        done
    else podman ps -a --format '{{.Names}} {{.ImageID}}' --no-trunc 2>/dev/null; fi)
    return 0
}

# An image an update went back from (kiwi-stack update: its container was not well on it) is not taken by an apply
# either: where the registry still has that one, the name points at the image the container had again. Pulled only
# with auto_update off, or when the machine lacks the image (an update with it on never leaves it so). The notes:
# "NAME REF NEW OLD WHEN KIND WHY" (kiwi-stack's went-back part); a container kept on its new image (KIND kept) stays
KS_WENT_BACK=${KS_WENT_BACK:-$KS_STATE_DIR/update-went-back}
KS_APPLIED=${KS_APPLIED:-/run/kiwi-stack/applied}       # its time: when an apply last went through the stack here
ks_went_back_stays() { # IMAGE   — just pulled
    local name ref bad old kind now
    [[ -s $KS_WENT_BACK ]] || return 0
    while read -r name ref bad old _ kind _; do
        [[ $ref == "$1" && $kind == back ]] || continue
        if [[ $KS_STACK_RUNTIME == podman ]]; then now=$(podman image inspect -f '{{.Id}}' "$1" 2>/dev/null || true)
        else now=$(docker image inspect -f '{{.Id}}' "$1" 2>/dev/null || true); fi
        [[ ${now#sha256:} == "$bad" ]] || continue
        if [[ $bad != "$old" && -n $old && $(ks_image_id "$KS_STACK_RUNTIME" "$old") == "$old" ]] && "$KS_STACK_RUNTIME" tag "$old" "$1" 2>/dev/null; then
            KS_PULL_RESULT[$1]=held
            ks_say "  $1 stays at ${old:0:12}: ${bad:0:12} went back when $name was updated (kiwi-stack status)"
        else
            KS_PULL_RESULT[$1]=unavailable
            ks_warn "$name: the earlier image cannot be put back"
        fi
    done < "$KS_WENT_BACK"
    return 0
}

# kiwi-stack verify after the start judges what this apply did: the stack as it was at the apply's start (a snapshot)
# and what it restarted. A container it did not touch, or one not well already at its start (one that restarts itself
# every few minutes), is named and does not stop the apply (the review of #84). A failure is said at once, the steps
# after it still run (the parts kept ready, the units, the parts' own scripts), and the apply fails at its end
KS_VERIFY_FAILED=0
KS_VERIFY_SNAP=${KS_VERIFY_SNAP:-/run/kiwi-stack/apply-snapshot}
ks_stack_snapshot() { # — each container of the stack now: "NAME ID STATE HEALTH" lines in KS_VERIFY_SNAP
    local s line id st hs
    mkdir -p "${KS_VERIFY_SNAP%/*}" 2>/dev/null || true
    for s in "${KS_STACK_SERVICES[@]}"; do
        if [[ $KS_STACK_RUNTIME == podman ]]; then
            line=$(podman container inspect -f '{{.Id}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' "$s" 2>/dev/null || true)
            if [[ -z $line ]]; then        # no container: its unit says whether it is between two of its restarts
                case $(systemctl is-active "$s.service" 2>/dev/null || true) in
                    activating) line="- restarting" ;;
                    failed) line="- failed" ;;
                    *) line="- absent" ;;
                esac
            fi
        else
            # (unhealthy with no check failed: only paused a moment ago, by a backup)
            line=$(docker container inspect -f '{{.ID}} {{.State.Status}} {{if .State.Health}}{{if or (ne .State.Health.Status "unhealthy") .State.Health.FailingStreak}}{{.State.Health.Status}}{{end}}{{end}}' "$s" 2>/dev/null || true)
            [[ -n $line ]] || line="- absent"
        fi
        id='' st='' hs=''
        read -r id st hs <<<"$line" || true
        echo "$s ${id:--} ${st:-absent} ${hs:--}"
    done > "$KS_VERIFY_SNAP" 2>/dev/null || true
    return 0
}
ks_stack_verify() { # RESTARTED...   — the containers this apply restarted; "all" when it started the whole stack
    if KS_VERIFY_SNAPSHOT=$KS_VERIFY_SNAP KS_VERIFY_RESTARTED="$*" KS_VERIFY_WAIT_NETWORK=${KS_WAIT_NETWORK:-0} /usr/local/bin/kiwi-stack verify; then return 0; fi
    ks_warn "the stack is not up — the containers above are not running, or not healthy (kiwi-stack logs <name>); the apply goes on and fails at its end"
    KS_VERIFY_FAILED=1
    return 0
}
# The host units a part cannot do without (`Needed=yes` in their [X-Kiwi] section, which systemd passes over) and that did
# not start: what they do is missing, or as it was before this apply. While restarts are held, only those that come before the
# containers were started: a new one of the others waits for the window with them (ks_stack_units_after)
ks_units_missing() {
    local unit dir=$KS_SYSTEMD_DIR
    for unit in "${KS_STACK_UNITS[@]}"; do
        if (( ${KS_HELD:-0} )) && ! ks_unit_before "$unit"; then continue; fi
        if grep -qsx 'Needed=yes' "$dir/$unit" && ! ks_unit_fine "$unit"; then printf '%s ' "$unit"; fi
    done
    return 0
}
ks_stack_verified() {
    local units; units=$(ks_units_missing)
    if [[ -n $units ]]; then
        (( ! KS_VERIFY_FAILED )) || ks_warn "the stack is not up either: the containers named above are not running, or not healthy (kiwi-stack logs <name>)"
        local u why=${units%% *}
        for u in $units; do if systemctl is-failed -q "$u" 2>/dev/null; then why=$u; break; fi; done      # (another one may only have waited for it)
        ks_not_up "did not start: ${units% }. The rest of this apply is done. Why: journalctl -u $why"
    fi
    (( ! KS_VERIFY_FAILED )) || ks_not_up "the stack is not up: the containers named above are not running, or not healthy after what this apply did (kiwi-stack logs <name>)$(ks_waits_said ". And ")"
    [[ -z ${KS_PROXY_REFUSED:-} ]] || ks_not_up "$KS_PROXY_REFUSED refused its new configuration (its own words above): it goes on with the one it had, and new or changed names do not answer yet"
}

# After an apply that ended well, the images of the stack's own repositories that nothing needs any more go (kiwi-stack
# old-images has the rules, and says what went and how much room that gave). Never a reason for an apply to fail.
ks_stack_old_images() {
    /usr/local/bin/kiwi-stack old-images quiet || ks_warn "the old images of the stack could not be looked at (kiwi-stack old-images)"
    return 0
}

ks_or_missing() { # MESSAGE   — a step failed: with an image that could not be pulled that is expected, and the apply
    # goes on to start the rest (it fails at its end, naming the image); without one it ends here as always
    if [[ -n ${KS_PULL_MISSING[*]:-} ]]; then ks_warn "$1 (missing: ${KS_PULL_MISSING[*]})"; return 0; fi
    ks_die "$1"
}

# ---- a pull, and the power ----------------------------------------------------------------
# Podman and Docker list a new image before its files are on the disk. When the power went within the next half a minute, its
# name led to an image with empty files: its container never started again, and a pull took the layers for present (seen on
# both, kiwi-server's backlog 798). So each pull is written down first, on the disk: "NAME OLD-ID BOOT PID" (none: no
# image had the name). The line goes when what came is on the disk, too, and no container starts on it before that. A line of
# an earlier boot is a pull the power cut short: what came goes, and the name leads to the image it had. No Internet is
# needed for that, no container is touched, and nothing has to be guessed about an image. "NAME OLD-ID - - again": nothing
# had come but maybe layers (ks_pull_over).
KS_PULLS=${KS_PULLS:-$KS_STATE_DIR/image-pulls}
KS_PULLS_SAID=${KS_PULLS_SAID:-/run/kiwi-stack/images-said}     # (kiwi-stack status)
KS_BOOT_ID=${KS_BOOT_ID:-/proc/sys/kernel/random/boot_id}
KS_PROC=${KS_PROC:-/proc}
ks_pulls_alone() { # COMMAND...: a start and an apply may both be at it when a machine comes up
    mkdir -p "${KS_PULLS%/*}" "${KS_PULLS_SAID%/*}" || return 1
    command -v flock >/dev/null 2>&1 || { "$@"; return; }
    { flock -w 120 6 && "$@" 6>&-; } 6>"$KS_PULLS_SAID.lock"
}
ks_pulls_write() { # IMAGE...: the lines without theirs, and with those on stdin
    local tmp; tmp=$(ks_beside "$KS_PULLS")
    { cat; [[ ! -s $KS_PULLS ]] || awk -v w=" $* " '!index(w, " " $1 " ")' "$KS_PULLS"; } > "$tmp" && ks_replace "$tmp" "$KS_PULLS"
}
# done with these. On a full disk all lines go rather than one stays: a container runs on that image from now on, for days
# maybe, and a start after that must not take it away
ks_pulls_done() { ks_pulls_write "$@" || rm -f -- "$KS_PULLS" "$(ks_beside "$KS_PULLS")"; }
ks_name_id() { # IMAGE: the ID its name leads to, also when the image is too damaged to be read
    local id name=$1; id=$(ks_image_id "$KS_STACK_RUNTIME" "$1")
    [[ ${1##*/} == *:* ]] || name+=:latest        # (without a tag it lists every tag of that repository)
    [[ -n $id ]] || id=$("$KS_STACK_RUNTIME" images -q --no-trunc "$name" 2>/dev/null </dev/null | head -n 1) || true
    echo "${id#sha256:}"
}
ks_pull_mark() { ks_pulls_alone ks_pull_mark_now "$@" || ks_warn "could not write down that $* is pulled: a power cut now may leave it damaged"; }
ks_pull_mark_now() { # IMAGE...: before their pull
    local img id again
    ks_pulls_back_now
    again=$(awk '$5 {print " again"; exit}' "$KS_PULLS" 2>/dev/null) || true       # (images share layers: any pull until then)
    for img; do
        id=$(ks_name_id "$img")
        echo "$img ${id:-none} $(cat "$KS_BOOT_ID") $$$again"
    done | ks_pulls_write "$@"
}
ks_pulled() { # RC IMAGE...: after their pull (RC: how it ended), before anything starts. 1: what came must not be used
    local rc=$1 img old _ again id brought='' lines='' out=0; shift
    [[ -s $KS_PULLS ]] || return 0
    while read -r img old _ _ again; do
        [[ " $* " == *" $img "* ]] || continue
        id=$(ks_name_id "$img")
        if [[ $id == "${old/#none/}" ]]; then
            [[ -z $again ]] || (( ! rc )) || lines+="$img $old - - again"$'\n'
        elif [[ -z $again ]] || ks_pull_over "$img" "$old" "$id"; then brought=1       # (only another image has to be written)
        else out=1; lines+="$img $old - - again"$'\n'; fi
    done < "$KS_PULLS"
    [[ -z $brought ]] || ks_images_to_disk
    printf '%s' "$lines" | ks_pulls_alone ks_pulls_done "$@" || true
    return "$out"
}
# Podman, and Docker's older store, list the layers of a pull before the image: after a cut they can lie there with empty files,
# and the next pull takes them for present. They go with the image that is made of them, so the first pull after such a cut is
# done twice: what came goes, without force, and is pulled again. Meanwhile the name leads to the image from before
ks_pull_over() { # IMAGE OLD-ID NEW-ID
    local said='' run=$KS_STACK_RUNTIME own=0
    ks_say "$1: the power cut its last pull short. It is pulled twice, for whole files"
    if [[ $2 != none ]]; then "$run" tag "$2" "$1" >/dev/null 2>&1 </dev/null || return 1
    elif [[ $run == docker ]]; then own=1                                              # (it has no untag)
    else podman untag "$3" "$1" >/dev/null 2>&1 </dev/null || return 1; fi
    if (( $("$run" images --no-trunc --format '{{.ID}} {{.Tag}}' </dev/null 2>/dev/null | grep -c "^sha256:$3 [^<]") > own )); then said="it has another name, too"
    elif said=$("$run" rmi "$3" 2>&1 >/dev/null </dev/null); then "$run" pull -q "$1" >/dev/null </dev/null; return; fi
    ks_warn "$1: the new image may be damaged and is not used. It could not be removed: $(tail -n 1 <<<"$said")"
    return 1
}
ks_images_to_disk() { # each file system the images are on, once
    local at dev seen=" " roots
    if [[ $KS_STACK_RUNTIME == podman ]]; then roots=$(timeout 60 podman info --format '{{.Store.GraphRoot}}' 2>/dev/null) || roots=/var/lib/containers/storage
    else roots="$(timeout 60 docker info --format '{{.DockerRootDir}}' 2>/dev/null || echo /var/lib/docker) /var/lib/containerd"; fi
    for at in $roots; do
        dev=$(stat -c %d -- "$at" 2>/dev/null) && [[ $seen != *" $dev "* ]] || continue
        seen+="$dev "
        ks_sync "$at" -f || ks_warn "the new images could not be written to the disk"
    done
}
# Docker's containerd store holds the layers of a pull by a lease, for 8 hours. After a cut in the middle of a pull they are
# not whole, and the next pull took them for present. A lease with an end (a container's has none) from before this boot is
# a pull that died with the power: it goes, and containerd clears its layers at once (--sync). In doubt, a clock that was
# set since the boot say, it stays: made before both beginnings of this boot, the one by today's clock and the one noted then
ks_containerd_store() { [[ $KS_STACK_RUNTIME == docker && $(timeout 60 docker info --format '{{.DriverStatus}}' 2>/dev/null) == *io.containerd.snapshotter* ]]; }
ks_leases_end() {
    local begin noted id made labels said
    ks_containerd_store || return 0
    begin=$(awk '$1 == "btime" {print $2}' "$KS_PROC/stat" 2>/dev/null) && noted=$(TZ=UTC LC_ALL=C systemctl show -p KernelTimestamp --value 2>/dev/null) &&
        [[ -n $begin && -n $noted ]] && noted=$(date -d "$noted" +%s 2>/dev/null) || { ks_warn "the pull that was cut short: no time of this boot, its layers stay"; return 0; }
    (( noted >= begin )) || begin=$noted
    said=$(timeout 60 ctr -n moby leases ls 2>&1) || { ks_warn "the pull that was cut short: containerd does not say what holds its layers: $(tail -n 1 <<<"$said")"; return 0; }
    while read -r id made labels; do
        [[ $labels == *containerd.io/gc.expire=* ]] && made=$(date -d "$made" +%s 2>/dev/null) && (( made < begin )) || continue
        said=$(timeout 60 ctr -n moby leases rm --sync "$id" 2>&1 </dev/null) || ks_warn "the pull that was cut short: its layers stay: $(tail -n 1 <<<"$said")"
    done <<<"$said"
}
ks_pulls_back() { [[ ! -s $KS_PULLS ]] || ks_pulls_alone ks_pulls_back_now || true; }     # before the first container of a start
ks_pulls_back_now() {
    local img old boot pid again id said here ended='' cut='' lines='' dealt=()
    [[ -s $KS_PULLS ]] && timeout 60 "$KS_STACK_RUNTIME" info >/dev/null 2>&1 || return 0       # (it does not answer: the lines wait)
    here=$(cat "$KS_BOOT_ID")
    while read -r img old boot pid again; do
        [[ $boot != - && ( $boot != "$here" || ! -d $KS_PROC/$pid ) ]] || continue         # (that pull is under way)
        dealt+=("$img")
        # its program was ended, and the power stayed: what came is whole. Its line must go before a container runs on it for
        # days: the next start would take that image away
        if [[ $boot != "$here" ]]; then cut=1; elif [[ -z $again ]]; then ended=1; continue; fi
        id=$(ks_name_id "$img")
        if [[ $id == "${old/#none/}" ]]; then         # (nothing came, or it went already)
            ks_containerd_store || lines+="$img $old - - again"$'\n'
            continue
        fi
        [[ $(ks_image_id "$KS_STACK_RUNTIME" "$old") == "$old" ]] || old=''
        # first the new one goes, then the name comes back: a power cut in between finds the line again. Without force: a
        # container that was made of it keeps it, and then it did run
        if [[ -n $id ]] && ! said=$("$KS_STACK_RUNTIME" rmi "$img" 2>&1 >/dev/null </dev/null); then
            said="$img: the power went while it was pulled, and it may be damaged. It could not be removed: $(tail -n 1 <<<"$said")"
        elif [[ -n $old ]] && "$KS_STACK_RUNTIME" tag "$old" "$img" >/dev/null 2>&1; then
            said="$img: the power went while it was pulled. It is the image from before again (${old:0:12}); the next update brings the new one"
        else said="$img: the power went while it was pulled. What had come is removed, and it is pulled again"; fi
        ks_warn "$said"; echo "$said" >> "$KS_PULLS_SAID"
    done < "$KS_PULLS"
    [[ -z $cut ]] || ks_leases_end
    [[ -z $ended ]] || ks_images_to_disk
    (( ! ${#dealt[@]} )) || printf '%s' "$lines" | ks_pulls_done "${dealt[@]}"
}

KS_ROOM_MADE=0           # an image found no room in this run, and the earlier images went
ks_pull_image() { # IMAGE
    local rc=0
    ks_pull_mark "$1"
    ks_pull_tries "$1" || rc=1
    ks_pulled "$rc" "$1" || { rc=1; KS_PULL_RESULT[$1]=failed; }
    return "$rc"
}
ks_pull_tries() { # IMAGE: three tries
    local n ok said before
    before=$(ks_image_id "$KS_STACK_RUNTIME" "$1")
    for n in 1 2 3; do
        said=$("$KS_STACK_RUNTIME" pull -q "$1" 2>&1 >/dev/null) && ok=1 || ok=0
        [[ -z $said ]] || printf '%s\n' "$said" >&2
        (( ! ok )) || break
        if grep -qiE 'no space left on device|disk quota exceeded' <<<"$said"; then KS_PULL_RESULT[$1]="no-space"
        elif grep -qiE '(^|[^[:alnum:].:-])429([^[:alnum:].]|$)|too ?many ?requests|rate limit|pull limit' <<<"$said"; then KS_PULL_RESULT[$1]="rate-limit"
        elif grep -qiE 'pinging container registry|dial tcp|i/o timeout|connection refused|no such host|TLS handshake timeout|503 Service|502 Bad Gateway|connection reset|network is unreachable|no route to host|temporary failure in name resolution|connection timed out' <<<"$said"; then KS_PULL_RESULT[$1]=network
        else KS_PULL_RESULT[$1]=failed; fi
        # no room: the images the containers ran before go, however full the disk is, and at once again when some went
        if (( ! KS_ROOM_MADE )) && [[ ${KS_PULL_RESULT[$1]} == no-space ]]; then
            KS_ROOM_MADE=1; said=$(/usr/local/bin/kiwi-stack old-images room 2>&1 </dev/null) || true
            [[ -z $said ]] || printf '%s\n' "$said"
            if [[ $said == *"old image(s) removed"* ]] && "$KS_STACK_RUNTIME" pull -q "$1" >/dev/null; then ok=1; break; fi
        fi
        ks_warn "pull of $1 failed (try $n of 3)"; sleep $((n * 10))
    done
    (( ok )) || return 1
    if [[ -n $before && $(ks_image_id "$KS_STACK_RUNTIME" "$1") == "$before" ]]; then KS_PULL_RESULT[$1]=current; else KS_PULL_RESULT[$1]=new; fi
}
ks_images_said() { [[ -z $KS_PULL_LINE ]] || echo "$KS_PULL_LINE"; }
ks_stack_pull() {
    # Every image before the first start, one after the other with retries and a
    # visible name: a target that starts a dozen cold pulls at once on a home
    # uplink times units out and the stack looks up while nothing runs.
    # An image this machine has already is not asked for again: newer ones come with the update
    # (the weekly timer, kiwi-stack update, kiwi-server apply --update), so an apply that changes
    # a setting does not wait for every registry (the owner, 18 Nov 2026: 31 images on papaya at
    # every apply). With auto_update off the apply is how images change: then every one is asked.
    local img want=()
    KS_PULL_MISSING=()
    [[ ${#KS_STACK_IMAGES[@]} -gt 0 ]] || return 0
    # a name the stack no longer has is pulled by nobody any more: its line goes (ks_pull_over)
    [[ ! -s $KS_PULLS ]] || mapfile -t want < <(awk -v w=" ${KS_STACK_IMAGES[*]} " '$3 == "-" && !index(w, " " $1 " ") {print $1}' "$KS_PULLS" 2>/dev/null)
    (( ! ${#want[@]} )) || ks_pulls_alone ks_pulls_write "${want[@]}" </dev/null || true
    want=()
    for img in "${KS_STACK_IMAGES[@]}"; do
        if { [[ " ${KS_ASKED[*]} " == *" $img "* ]] || { [[ ${KS_STACK_AUTO_UPDATE:-registry} == registry ]] && ! ks_retry_image "$img"; }; } && ks_image_here "$img"; then
            KS_PULL_RESULT[$img]=${KS_PULL_RESULT[$img]:-here}
            continue
        fi
        want+=("$img")
    done
    if [[ ${#want[@]} -eq 0 ]]; then
        ks_say "all ${#KS_STACK_IMAGES[@]} images are here (newer ones come with the update: kiwi-stack update)"
        return 0
    fi
    ks_stack_make_room "${want[@]}"
    if [[ ${KS_STACK_AUTO_UPDATE:-registry} == registry ]]; then
        ks_say "pulling ${#want[@]} of ${#KS_STACK_IMAGES[@]} images: the ones this machine does not have yet"
    else
        ks_say "pulling ${#want[@]} images (auto_update is off: the apply brings the newer ones)"
    fi
    # (a cache on the LAN that goes in the middle holds no pull up: kiwi-stack cache-watch)
    [[ ! -x /usr/local/bin/kiwi-stack ]] || ( /usr/local/bin/kiwi-stack cache-watch $$ </dev/null >/dev/null 2>&1 7>&- 8>&- & )
    for img in "${want[@]}"; do
        if [[ ${KS_PULL_RESULT[$img]:-} != new ]] && ! ks_pull_image "$img"; then
            # a registry that is down must not stop an apply that has the image already
            if { [[ $KS_STACK_RUNTIME == podman ]] && podman image exists "$img"; } ||
               { [[ $KS_STACK_RUNTIME == docker ]] && docker image inspect "$img" >/dev/null 2>&1; }; then
                ks_warn "cannot pull $img: going on with the copy this machine has"
                continue
            fi
            if ks_earlier_image "$img"; then continue; fi
            # one image that cannot be pulled does not stop the rest (a RAM master has no copy of anything at
            # every boot: the research of 13 Dec 2026, C1). What needs it waits; the apply still fails at its end
            if [[ -n ${KS_CHANGE:-} ]] && (( ! ${KS_CHANGE_DONE:-0} )); then ks_warn "cannot pull $img, and ${KS_STACK_RUNTIME^} has no copy"       # (before a change of the runtime: refused)
            else ks_warn "cannot pull $img, and this machine has no copy: what needs it waits, the rest starts"; fi
            KS_PULL_MISSING+=("$img")
            continue
        fi
        ks_say "  $img"
        ks_went_back_stays "$img"
    done
}

# Keep the names across applies: a tag made by ks_earlier_image looks just like a successful pull on the next run.
# An app that needs a backup must be asked about that image before its files change, as with auto_update off.
ks_pull_waits() {
    local img svc q pending=${KS_PENDING%/*}/pull-pending names=()
    (( ${#KS_PULL_RESULT[@]} )) || return 0
    mapfile -t names < <(printf '%s\n' "${!KS_PULL_RESULT[@]}" | LC_ALL=C sort)
    KS_PULL_LINE=images:
    for img in "${names[@]}"; do
        KS_PULL_LINE+=" $img=${KS_PULL_RESULT[$img]}"
        case ${KS_PULL_RESULT[$img]} in new|current|here|held|backup) continue ;; esac
        [[ " ${KS_PULL_WAIT[*]} " != *" $img "* ]] || continue
        echo "not updated yet: $img"
        KS_PULL_WAIT+=("$img")
    done
    (( ${#KS_PULL_WAIT[@]} )) || return 0
    # A second partial pull can have brought some of them. Their restarts need not wait for the rest.
    [[ -n ${KS_RETRIED+set} ]] || KS_RETRIED=$(cat -- "$pending" 2>/dev/null) || true       # (what this apply tried again)
    { printf '%s\n' "${KS_PULL_WAIT[@]}" > "$pending.tmp" && ks_replace "$pending.tmp" "$pending"; } \
        || ks_warn "could not write down which images are still to come (is the disk full?): the next apply asks for changed ones only"
    for svc in "${KS_STACK_SERVICES[@]}"; do
        [[ " ${KS_IMAGES_WAITING[*]} " != *" $svc "* ]] || continue
        img=$(ks_app_unit here "$KS_STACK_RUNTIME" "$KS_STACK_DIR" "$svc" | ks_unit_image) || continue
        [[ -n $img && " ${KS_PULL_WAIT[*]} " == *" $img "* ]] || continue
        if [[ $KS_STACK_RUNTIME == docker ]]; then
            # Compose would replace a running container just for the fallback tag.
            # A failed refresh of the name it already uses needs no special handling.
            q=$(docker container inspect -f '{{.Config.Image}}' "$svc" 2>/dev/null) || continue
            ks_same_name "$q" "$img" && continue
        fi
        ks_warn "$svc waits for $img (${KS_PULL_RESULT[$img]}). The next apply tries again."
        KS_KEPT+=("$svc"); KS_IMAGES_WAITING+=("$svc")
        # A change to the image name alone has not reached restart-pending yet. Keep that restart too.
        if grep -qsxF -- "$svc" "$KS_PENDING" "$(ks_pending_images)" "$(ks_pending_names)"; then KS_KEPT_DUE+=("$svc"); fi
        [[ $KS_STACK_RUNTIME == podman ]] || continue
        # A boot before then must still start the old version, even when the new name is in another repository.
        q=$KS_QUADLET_DIR/$svc.container
        if [[ -n ${KS_BEFORE_UNIT[$q]:-} && " ${KS_PULL_MISSING[*]} " == *" $img "* ]]; then
            base64 -d <<<"${KS_BEFORE_UNIT[$q]}" | ks_write "$q" 0600 "$(stat -c %U:%G -- "$q")"
            KS_RELOAD_DUE=1
        fi
    done
    [[ $KS_STACK_RUNTIME != podman ]] || ks_reload
    return 0
}

ks_stack_install_cli() {
    # the kiwi-stack CLI and this library itself, so `kiwi-stack apply DIR` can run a
    # bundle rendered elsewhere (kiwi-modules) without a role script
    ks_file kiwi-stack /usr/local/bin/kiwi-stack 0755
    ks_file kiwi-stack-lib /usr/local/lib/kiwi-stack/lib.sh 0644
    if [[ -e $KS_WG_SCRIPT ]]; then ks_wg_install; fi       # (a machine with keys of its own: the script as this release has it)
}

ks_time_unit() { # the running service that keeps this machine's clock right: its unit, or nothing
    local u
    for u in chronyd chrony systemd-timesyncd ntpsec ntp openntpd; do
        if systemctl is-active -q "$u.service" 2>/dev/null; then echo "$u.service"; return 0; fi
    done
    return 0
}

ks_time_chrony() {
    # Where the network's time comes from (no time server of the network above it: a master, one that serves the time
    # itself), Debian's systemd-timesyncd gives way to chrony: only chrony asks servers that prove who they are (NTS,
    # ks_time_servers). The package takes timesyncd's place; a timesyncd switched off on purpose is left alone
    local servers=("${KS_STACK_NTP[@]+"${KS_STACK_NTP[@]}"}")
    [[ ${#servers[@]} -eq 0 ]] && ks_is_debian || return 0
    systemctl is-active -q systemd-timesyncd.service 2>/dev/null || return 0
    ! systemctl cat chrony.service >/dev/null 2>&1 || return 0
    # (in a subshell: an apt that does not work ends the role otherwise, and the clock is kept as it was)
    if (ks_apt chrony) && ks_enable --now chrony.service; then
        ks_say "time: chrony instead of systemd-timesyncd, for time servers that prove who they are (NTS)"
    else
        ks_warn "time: chrony could not be installed: systemd-timesyncd keeps the clock, without NTS"
    fi
}

ks_time_service() {
    # Every machine keeps its time. A Debian or Armbian adopted as it runs may have nothing that does (a server was
    # 23 minutes ahead after half a year, 15 Dec 2026), and the steps below only told a service that was there whom
    # to ask. One that is there and off is switched on; a masked one was switched off on purpose and stays so.
    local u state
    ks_time_chrony
    [[ -z $(ks_time_unit) ]] || return 0
    for u in chronyd.service chrony.service systemd-timesyncd.service; do
        systemctl cat "$u" >/dev/null 2>&1 || continue
        state=$(systemctl is-enabled "$u" 2>/dev/null || true)
        if [[ $state == masked* ]]; then ks_say "time: $u is masked on this machine: left as it is"; return 0; fi
        ks_say "time: $u was off: on from now on"
        ks_enable --now "$u" || ks_warn "time: $u did not start: the clock of this machine is not kept right"
        ks_time_first; return 0
    done
    ks_is_debian || { ks_warn "time: nothing on this machine keeps its clock right"; return 0; }
    ks_say "time: nothing kept this machine's clock right: systemd-timesyncd does from now on"
    # (in a subshell: an apt that does not work ends the role otherwise, and the stack matters more)
    if ! (ks_apt systemd-timesyncd) || ! ks_enable --now systemd-timesyncd.service; then
        ks_warn "time: systemd-timesyncd could not be installed: the clock of this machine is not kept right"; return 0
    fi
    ks_time_first
}

ks_time_first() {
    # the clock right before the tunnel opens: WireGuard refuses a machine whose clock is set back after its first
    # handshake, until the old time has passed. Half a minute at most
    local n
    for (( n = ${KS_TIME_WAIT:-30}; n > 0; n-- )); do
        [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) != yes ]] || return 0
        sleep 1
    done
    ks_say "time: not synchronized yet: going on"
}

ks_time_sync_at_boot() {
    # WireGuard ignores a handshake older than the newest it has seen from that peer, so a
    # tunnel opened before NTP steps a fast clock back shuts the machine out until real time
    # catches up. A stack with a VPN client waits for the clock at boot, bounded so a machine
    # without NTP still comes up.
    [[ -n ${KS_STACK_VPN_CONTAINER:-} || " ${KS_STACK_MODULES[*]:-} " == *" mesh "* ]] || return 0
    local wait=systemd-time-wait-sync.service
    # systemd's waiter only wakes when the clock is stepped or timesyncd says so. chrony
    # trims a clock that is already close, so behind chrony it sits out its whole timeout
    # and fails, at every boot. chrony brings its own waiter.
    if { systemctl is-enabled -q chronyd.service 2>/dev/null || systemctl is-enabled -q chrony.service 2>/dev/null; } && systemctl cat chrony-wait.service >/dev/null 2>&1; then
        ks_disable "$wait"
        systemctl reset-failed "$wait" 2>/dev/null || true
        wait=chrony-wait.service
    elif [[ ! -x /usr/lib/systemd/systemd-time-wait-sync ]]; then
        return 0
    fi
    # Bounded, and ending well either way: run into systemd's timeout the waiter counted as a
    # failed unit, which `status` then showed as a problem of a machine that had none.
    local cmd
    if [[ $wait == chrony-wait.service ]]; then
        cmd="$(command -v chronyc || echo /usr/bin/chronyc) -h 127.0.0.1,::1 waitsync 30 0.1 0.0 3"
    else
        cmd="timeout 90 /usr/lib/systemd/systemd-time-wait-sync"
    fi
    printf '%s\n' '[Service]' 'ExecStart=' \
        "ExecStart=/bin/sh -c '$cmd || echo \"the clock is not synchronized after 90 seconds: going on\"'" \
        'TimeoutStartSec=120' |
        ks_unit "$wait.d/90-kiwi.conf"
    ks_enable "$wait"
    systemctl reset-failed "$wait" 2>/dev/null || true
}

# public time servers with NTS: Germany's national metrology institute (PTB) and Sweden's internet exchange (Netnod)
KS_NTS_SERVERS=(ptbtime1.ptb.de ptbtime2.ptb.de nts.netnod.se)

ks_time_servers() { # KS_STACK_NTP: the time servers this machine asks first (its site's, else the master's)
    # The network's own Pi-hole answers time questions (the dns module); the public pool stays behind
    # it. timesyncd takes its fallbacks only when no server is named, so the pool is named after ours.
    local conf=/etc/systemd/timesyncd.conf.d/50-kiwi.conf begin="# kiwi-server: begin" end="# kiwi-server: end"
    local servers=("${KS_STACK_NTP[@]+"${KS_STACK_NTP[@]}"}") changed=""     # a bundle from before has none
    if systemctl is-active -q chronyd.service 2>/dev/null || systemctl is-enabled -q chronyd.service 2>/dev/null ||
            systemctl is-active -q chrony.service 2>/dev/null; then
        # Fedora's file, or Debian's (looked for in Fedora's place only, a Debian with chrony never asked the network's)
        local f=${KS_CHRONY_CONF:-/etc/chrony.conf} unit=chronyd.service lines="" old=""
        [[ -f $f ]] || f=${KS_CHRONY_CONF_DEBIAN:-/etc/chrony/chrony.conf}
        [[ -f $f ]] || return 0
        systemctl cat "$unit" >/dev/null 2>&1 || unit=chrony.service
        if [[ ${#servers[@]} -gt 0 ]]; then
            lines=$(printf '%s\n' "$begin (the network's time servers first, the pool below stays)"; printf 'server %s iburst prefer\n' "${servers[@]}"; printf '%s\n' "$end")
        else
            # none of the network's above it (a master, a machine that serves the time itself): the network's time
            # comes from here, so from servers that prove who they are (NTS). chrony prefers them; where their port
            # (4460/tcp) is closed, the pool below keeps the clock as before
            lines=$(printf '%s\n' "$begin (time servers that prove who they are first, NTS; the pool below stays)"; printf 'server %s iburst nts\n' "${KS_NTS_SERVERS[@]}"; printf '%s\n' "$end")
        fi
        old=$(sed -n "/^$begin/,/^$end/p" "$f")
        if [[ $old != "$lines" ]]; then
            # the new file whole beside it, then in its place on the disk: written into the file itself, a power
            # cut in the middle left chrony.conf empty (the research of 13 Dec 2026)
            { if [[ -n $lines ]]; then printf '%s\n' "$lines"; fi; sed "/^$begin/,/^$end/d" "$f"; } > "$f.kiwi"
            chmod --reference="$f" "$f.kiwi" 2>/dev/null || chmod 0644 "$f.kiwi"
            ks_replace "$f.kiwi" "$f"
            systemctl restart "$unit" 2>/dev/null || true
            changed=chrony
        fi
    elif systemctl cat systemd-timesyncd.service >/dev/null 2>&1; then
        if [[ ${#servers[@]} -gt 0 ]]; then
            local pool=pool.ntp.org
            [[ -r /etc/os-release ]] && grep -qi '^ID=debian\|^ID_LIKE=.*debian' /etc/os-release && pool="0.debian.pool.ntp.org 1.debian.pool.ntp.org"
            local drop
            drop=$(printf '%s\n' "# kiwi-server: the network's time servers first, then the public pool" '[Time]' "NTP=${servers[*]} $pool")
            if [[ $(cat "$conf" 2>/dev/null) != "$drop" ]]; then
                ks_write "$conf" 0644 <<<"$drop"
                changed=timesyncd
            fi
        elif [[ -f $conf ]]; then
            rm -f "$conf"
            changed=timesyncd
        fi
        [[ -n $changed ]] && systemctl restart systemd-timesyncd.service 2>/dev/null || true
    fi
    if [[ -n $changed ]]; then
        if [[ ${#servers[@]} -gt 0 ]]; then
            ks_say "time: asks ${servers[*]} first ($changed), the public pool behind it"
        elif [[ $changed == chrony ]]; then
            ks_say "time: asks ${KS_NTS_SERVERS[*]} first, which prove who they are (NTS), the public pool behind it"
        else
            ks_say "time: the public pool only ($changed)"
        fi
    fi
}

# ---- known noise in the log ----------------------------------------------------------------------------------------
# Two programs fill a machine's log with lines that mean nothing for the network. The owner (18 Dec 2026): "silence both,
# but make that visible, so that in case that's fixed we don't suppress anything else with that". So each is silenced
# only while the program itself still says it, tested on the program at every apply (never by its version), and the
# silence goes as soon as it no longer does. Nothing broader: no filter of the journal, no rate limit, no other unit.
# What is silenced is listed in KS_SILENCED, a line each: NAME SINCE MESSAGE (kiwi-server's status reports the list, a
# machine's Details in the app and on the page shows it). What someone else silenced is left alone, and not listed.
KS_SILENCED=${KS_SILENCED:-/etc/kiwi-server/silenced}
KS_SSH_GENERATOR=${KS_SSH_GENERATOR:-/usr/lib/systemd/system-generators/systemd-ssh-generator}
KS_GENERATORS_ETC=${KS_GENERATORS_ETC:-/etc/systemd/system-generators}
KS_SEDISPATCH_CONF=${KS_SEDISPATCH_CONF:-/etc/audit/plugins.d/sedispatch.conf}
KS_SILENCE=()

ks_silenced_had() { # NAME   — on the list: this tool silenced it before
    [[ -f $KS_SILENCED ]] && awk -v n="$1" '$1 == n {f = 1} END {exit !f}' "$KS_SILENCED"
}

ks_silence_ssh_generator() {
    # systemd 257 (Debian 13) in a virtual machine without AF_VSOCK: at every reload of systemd (every apply reloads)
    # its generator for SSH over AF_VSOCK logs "Failed to query local AF_VSOCK CID: Cannot assign requested address"
    # and fails (65 times in one boot of a kiwi2 machine). The network uses neither SSH over AF_VSOCK nor the other
    # sockets of that generator. A link of its name to /dev/null in /etc masks it (systemd.generator(7)). Whether it
    # still says it: the generator itself, run into three empty folders, its words on stderr at systemd's default level
    local name=systemd-ssh-generator mask=$KS_GENERATORS_ETC/systemd-ssh-generator tmp said="" ours=0
    if [[ -x $KS_SSH_GENERATOR ]] && tmp=$(mktemp -d 2>/dev/null); then
        env -u JOURNAL_STREAM -u SYSTEMD_EXEC_PID SYSTEMD_LOG_TARGET=console SYSTEMD_LOG_LEVEL=info SYSTEMD_LOG_COLOR=0 \
            timeout 20 "$KS_SSH_GENERATOR" "$tmp/normal" "$tmp/early" "$tmp/late" </dev/null >/dev/null 2>"$tmp/said" || true
        said=$(grep -m 1 'AF_VSOCK CID' "$tmp/said" 2>/dev/null | tr -cd '[:print:]' | cut -c1-200 || true)
        rm -rf "$tmp"
    fi
    if ks_silenced_had "$name"; then ours=1; fi
    if [[ -n $said ]]; then
        if [[ ! -e $mask && ! -L $mask ]]; then
            if mkdir -p "$KS_GENERATORS_ETC" && ln -s /dev/null "$mask"; then
                ours=1
                ks_say "log: $name masked: it says \"$said\" at every reload of systemd"
            else
                ks_warn "log: $name could not be masked"
            fi
        fi
        if (( ours )) && [[ $(readlink "$mask" 2>/dev/null || true) == /dev/null ]]; then KS_SILENCE+=("$name $said"); fi
    elif (( ours )); then
        # fixed (or gone): its mask goes, so that nothing else it might say is kept out of the log
        if [[ $(readlink "$mask" 2>/dev/null || true) == /dev/null ]]; then rm -f "$mask"; fi
        ks_say "log: $name no longer says \"Failed to query local AF_VSOCK CID\": its mask is gone"
    fi
}

ks_silence_setroubleshoot() {
    # uCore ships setroubleshoot-server. Its audit plugin, sedispatch, hands each SELinux denial to setroubleshootd, which
    # writes its analysis into the log; on uCore it fails at that ("failed to load catchall_boolean plugin: No module
    # named 'six'", 15,000 lines a day on one machine, 28 Nov 2026). The plugin is switched off with its own switch
    # (active = no): setroubleshootd then never starts for a denial, and the denials stay in the audit log. A mask of
    # setroubleshootd.service would not do: the plugin still asks D-Bus to start it, and dbus-broker logs each time that
    # the unit is masked. Off while setroubleshoot is installed; once it is gone, the file it left goes, and the line
    local name=setroubleshoot conf=$KS_SEDISPATCH_CONF bin="" ours=0 mode owner
    local what="SELinux is preventing ... (one analysis per denial; the denials stay in the audit log)"
    if [[ -f $conf ]]; then
        bin=$(sed -n 's/^[[:space:]]*path[[:space:]]*=[[:space:]]*\([^[:space:]]*\).*/\1/p' "$conf" | head -n 1 || true)
    fi
    if ks_silenced_had "$name"; then ours=1; fi
    if [[ -n $bin && -x $bin ]]; then
        if grep -Eiq '^[[:space:]]*active[[:space:]]*=[[:space:]]*yes' "$conf"; then
            mode=$(stat -c %a "$conf"); owner=$(stat -c %U:%G "$conf")
            if sed -E 's/^([[:space:]]*active[[:space:]]*=[[:space:]]*)[Yy][Ee][Ss]/\1no/' "$conf" | ks_write "$conf" "$mode" "$owner"; then
                if command -v restorecon >/dev/null 2>&1; then restorecon "$conf" 2>/dev/null || true; fi
                # auditd reads its plugins again on SIGHUP, and stops one that is switched off
                auditctl --signal reload >/dev/null 2>&1 || pkill -HUP -x auditd 2>/dev/null || true
                ours=1
                ks_say "log: setroubleshoot's audit plugin (sedispatch) off: no analysis of each SELinux denial in the log, the denials stay in the audit log"
            else
                ks_warn "log: setroubleshoot's audit plugin could not be switched off"
            fi
        fi
        if (( ours )); then KS_SILENCE+=("$name $what"); fi
    elif (( ours )); then
        if [[ -f $conf ]] && grep -Eiq '^[[:space:]]*active[[:space:]]*=[[:space:]]*no' "$conf"; then rm -f "$conf"; fi
        ks_say "log: setroubleshoot is gone: nothing of it is silenced any more"
    fi
}

ks_silence() { # the known noise of this machine's log: silenced while it is there, listed in KS_SILENCED
    local line name since out=""
    KS_SILENCE=()
    ks_silence_ssh_generator
    ks_silence_setroubleshoot
    for line in "${KS_SILENCE[@]+"${KS_SILENCE[@]}"}"; do
        name=${line%% *}
        since=$(awk -v n="$name" '$1 == n {print $2; exit}' "$KS_SILENCED" 2>/dev/null || true)
        [[ $since =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || since=$(date -u +%F)
        out+="$name $since ${line#* }"$'\n'
    done
    if [[ -n $out ]]; then
        printf '# NAME SINCE MESSAGE: kept out of the log by kiwi-stack, tested again at each apply\n%s' "$out" |
            ks_write "$KS_SILENCED" 0644
    elif [[ -f $KS_SILENCED ]]; then
        rm -f "$KS_SILENCED"
    fi
}

ks_stack_units() { # the service that brings the stack up, and the two maintenance timers
    local vpn_restart=${KS_ROLE_DAILY_VPN_RESTART:-} weekly=${KS_ROLE_WEEKLY_UPDATE:-} rt_unit="" rt_requires=""
    if [[ $KS_STACK_RUNTIME == docker ]]; then rt_unit="docker.service"; rt_requires="Requires=docker.service"; fi
    ks_unit kiwi-stack.service <<UNIT
[Unit]
Description=Kiwi Server stack ($KS_ROLE: ${KS_STACK_MODULES[*]}, $KS_STACK_RUNTIME)
Documentation=https://github.com/derlocke-ng/kiwi-server
After=$rt_unit network-online.target time-sync.target
Wants=network-online.target
$rt_requires

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/kiwi-stack start
ExecStop=/usr/local/bin/kiwi-stack stop
TimeoutStartSec=0
TimeoutStopSec=180

[Install]
WantedBy=multi-user.target
UNIT
    # a restart of a master: systemd stops this one first (what starts after the containers stops before them), while
    # everything still runs, and waits for it (ks_leave)
    if [[ $(ks_stack_names_view 2>/dev/null) == master\ * ]]; then
        ks_unit kiwi-leave.service <<UNIT
[Unit]
Description=Kiwi Server: this master's names lead to the other master before it stops
After=$rt_unit network-online.target kiwi-stack.service $KS_STACK_PREFIX-vpn-server.service $KS_STACK_PREFIX-pihole.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/kiwi-stack stay
ExecStop=/usr/local/bin/kiwi-stack leave
TimeoutStopSec=90

[Install]
WantedBy=multi-user.target
UNIT
        ks_enable --now kiwi-leave.service || true
    elif [[ -e ${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-leave.service ]]; then       # (no master any more)
        ks_disable --now kiwi-leave.service
        rm -f "${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-leave.service"
        ks_reload
    fi
    if [[ -n $vpn_restart && -n $KS_STACK_VPN_CONTAINER ]]; then
        ks_unit kiwi-stack-vpn-restart.service <<UNIT
[Unit]
Description=Kiwi Server: restart the VPN client (new exit address)
After=$rt_unit kiwi-stack.service
ConditionPathExists=!/run/kiwi-stack/stopped
$rt_requires

[Service]
Type=oneshot
ExecStart=/usr/local/bin/kiwi-stack vpn-restart
UNIT
        ks_timer kiwi-stack-vpn-restart.timer <<UNIT
[Unit]
Description=Kiwi Server: daily VPN client restart

[Timer]
OnCalendar=*-*-* $vpn_restart:00
Persistent=false

[Install]
WantedBy=timers.target
UNIT
        ks_enable --now kiwi-stack-vpn-restart.timer
    elif [[ -f ${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-stack-vpn-restart.timer ]]; then
        # the setting emptied (a node whose VPN client goes to the network's own master): the timer goes too
        ks_disable --now kiwi-stack-vpn-restart.timer
        rm -f "${KS_SYSTEMD_DIR:-/etc/systemd/system}"/kiwi-stack-vpn-restart.{timer,service}
        KS_RELOAD_DUE=1
    fi
    # the master by name: kiwi-stack resolves it before the VPN client starts (kiwi-stack start), and looks
    # every minute whether the name answers with another address (kiwi-stack endpoint)
    if [[ -n $KS_STACK_VPN_CONTAINER ]] && grep -Eq '^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*[^0-9[[:space:]]' \
            "$KS_STACK_DIR/$KS_STACK_PREFIX-vpn-client/wg0.conf" 2>/dev/null; then
        ks_unit kiwi-stack-endpoint.service <<UNIT
[Unit]
Description=Kiwi Server: where the master's name points now
After=$rt_unit network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/kiwi-stack endpoint
UNIT
        ks_unit kiwi-stack-endpoint.timer <<UNIT
[Unit]
Description=Kiwi Server: follow the master's name every minute

[Timer]
OnBootSec=90s
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
UNIT
        ks_enable --now kiwi-stack-endpoint.timer
    elif [[ -f ${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-stack-endpoint.timer ]]; then
        ks_disable --now kiwi-stack-endpoint.timer
        rm -f "${KS_SYSTEMD_DIR:-/etc/systemd/system}"/kiwi-stack-endpoint.{timer,service}
        KS_RELOAD_DUE=1
    fi
    if [[ -n $weekly ]]; then
        ks_unit kiwi-stack-update.service <<UNIT
[Unit]
Description=Kiwi Server: pull new images and restart the stack
After=$rt_unit kiwi-stack.service
ConditionPathExists=!/run/kiwi-stack/stopped
$rt_requires

[Service]
Type=oneshot
ExecStart=/usr/local/bin/kiwi-stack update
# 75: the lock or some images must wait. The update runs again in 6 hours
SuccessExitStatus=75
UNIT
        ks_timer kiwi-stack-update.timer <<UNIT
[Unit]
Description=Kiwi Server: weekly stack update

[Timer]
OnCalendar=$weekly:00
Persistent=true
# each machine at its own fixed time within two hours of the set one, not every machine in the same ten minutes (the
# master and the nodes behind it restarted their VPN at once; the research of 13 Dec 2026, the owner's yes)
RandomizedDelaySec=2h
FixedRandomDelay=true

[Install]
WantedBy=timers.target
UNIT
        ks_enable --now kiwi-stack-update.timer
    else
        # the setting emptied: never. Its timer and a retry that waits go too; the machine went on updating every week
        # (the outside review of 20 Dec 2026, U4)
        if [[ -f ${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-stack-update.timer ]]; then
            ks_disable --now kiwi-stack-update.timer
            rm -f "${KS_SYSTEMD_DIR:-/etc/systemd/system}"/kiwi-stack-update.{timer,service}
            KS_RELOAD_DUE=1
        fi
        systemctl stop 'kiwi-stack-update-again*.timer' >/dev/null 2>&1 || true
    fi
    ks_reload
}

ks_stack_firewall() {
    if [[ -n ${KS_STACK_PORTS[*]:-} || -s $KS_STATE_DIR/ufw-id || " ${KS_STACK_QUADLETS[*]:-} " == *".network "* ]]; then
        ks_firewall_open "${KS_STACK_PORTS[@]}"
    fi
}

ks_without_ipv6() {
    local disable=${KS_IPV6_DISABLE:-/sys/module/ipv6/parameters/disable}
    [[ ! -e ${KS_IPV6_SETTINGS:-/proc/sys/net/ipv6} || ( -r $disable && $(<"$disable") == 1 ) ]] || return 0
    local key text less changed=0
    for key in stack/docker-compose.yml "${KS_STACK_QUADLETS[@]/#/quadlet/}"; do
        case $key in *.yml|*.network|*.container) ;; *) continue ;; esac
        text=$(ks_content "$key" && echo .)
        less=$(ks_network_v4 <<< "$text")
        [[ $less != "$text" ]] || continue
        KS_FILES[$key]=$(printf '%s' "${less%.}" | base64 -w0)
        changed=1
    done
    if (( changed )); then ks_warn "This kernel has no IPv6 support. The stack will use IPv4 only."; fi
}

ks_incoming_ra() {
    [[ ${KS_RA_CHECKED:-0} == 0 ]] || return 0
    local q
    ks_without_ipv6
    if [[ ${KS_STACK_RUNTIME:-} == docker ]]; then
        if ks_network_ipv6 "$(ks_content stack/docker-compose.yml | ks_compose_part)"; then ks_keep_ra
        else ks_docker_ra; fi
    else
        for q in "${KS_STACK_QUADLETS[@]}"; do
            if [[ $q == *.network ]] && ks_network_ipv6 "$(ks_content "quadlet/$q")"; then ks_keep_ra; break; fi
        done
    fi
}

ks_stack_apply() {
    (( KS_STACK )) || ks_die "ks_stack_apply called for a role without modules"
    local u=$KS_STACK_USER unit url step restarted=0 touched=()
    ks_incoming_ra
    ks_change_on
    ks_stack_snapshot       # (the stack as it is before anything changes: what verify holds this apply to)
    ks_took "before the stack"
    ks_ensure_user "$u" 1000
    if [[ $KS_STACK_RUNTIME == podman ]]; then
        ks_ensure_podman
    else
        ks_ensure_docker "${KS_ROLE_DOCKER_SOURCE:-ce}"
        ks_add_to_group "$u" docker
        [[ -z ${KS_ADMIN_USER:-} ]] || ks_add_to_group "$KS_ADMIN_USER" docker
    fi
    ks_took "the user and the container runtime"
    ks_app_tools; ks_took ks_app_tools
    for step in ks_stack_host_prep ks_stack_hosts ks_local_cache ks_stack_unpack ks_stack_install_cli ks_cache_near \
                ks_firewall_trust_stack ks_firewall_trust_mesh ks_firewall_inner ks_firewall_lan ks_firewall_ra ks_vlans ks_time_service ks_time_sync_at_boot ks_time_servers; do
        "$step"; ks_took "$step"
    done
    ks_reload all; ks_took "systemctl daemon-reload"
    ks_stack_units_before; ks_took ks_stack_units_before
    ks_stack_pull; ks_pull_waits; ks_took ks_stack_pull
    ks_stack_firewall; ks_took ks_firewall_open
    ks_say "starting the stack (${KS_STACK_MODULES[*]})"
    ks_stack_units; ks_took ks_stack_units
    ks_enable kiwi-stack.service
    ks_change_end
    if ks_podman_network_due; then
        ks_podman_network_waits || restarted=1
    elif [[ $KS_STACK_RUNTIME == podman ]] && systemctl -q is-active kiwi-stack.service && (( ! ${KS_STACK_FROM_THE_START:-0} || ${#KS_IMAGES_WAITING[@]} )); then
        # a running stack: what is new starts, what changed restarts (a bind mount keeps the old
        # inode, so a changed file needs it), and the rest goes on serving (problem 55). What
        # lives in another's network follows it by BindsTo.
        local changed=() svc
        mapfile -t changed < <(ks_stack_restart_due)
        ks_stack_names_now; changed+=("${KS_NAMES_FAILED[@]}")
        ks_stack_images_now "${changed[@]}"; changed+=("${KS_IMAGES_MOVED[@]}")
        ks_say "the stack is running: restarting what changed (${changed[*]:-nothing}), starting what is new"
        KS_RELOADED=1 /usr/local/bin/kiwi-stack up || ks_or_missing "the stack did not start — journalctl -u kiwi-stack"
        local failed=0
        if ks_stack_hold "${changed[@]}"; then failed=1; else touched=("${changed[@]}"); fi      # (held: the list of what waits stays)
        (( failed )) || ks_stack_leave "${changed[@]}"
        (( failed )) || for svc in "${changed[@]}"; do
            [[ -e ${KS_SLEEPING:-/run/kiwi-stack/sleeping}/$svc ]] && continue
            [[ $svc == *-tang-* && -e ${KS_RINGS_STOPPED:-/etc/kiwi/rings-stopped}/${svc#*-tang-} ]] && continue
            if [[ " ${KS_STACK_LEASED[*]:-} " == *" $svc "* ]]; then    # only if it runs: it runs by its permission
                systemctl try-restart "$svc.service" || { ks_warn "$svc did not restart — kiwi-stack logs $svc"; failed=1; }
                continue
            fi
            systemctl restart "$svc.service" || { ks_warn "$svc did not restart — kiwi-stack logs $svc"; failed=1; }
        done
        if (( ${#changed[@]} )); then ks_mesh_route_again; fi
        ks_stack_tls_reload "${changed[@]}" || failed=1      # new certificates, a new configuration: at once, held restarts or not
        (( failed )) || ks_stack_restarted
    elif ks_docker_runs; then
        ks_docker_up
        touched=("${KS_TOUCHED[@]}")
        restarted=$KS_DOCKER_WHOLE
    else
        restarted=1
    fi
    if (( restarted )); then
        # the first apply, a stopped stack or a recreated network: everything from the start
        ks_apply_whole
    fi
    ks_firewall_inner settled
    ks_took "up, and the restarts of what changed"
    if [[ $KS_STACK_RUNTIME == docker ]]; then ks_resolved_restore; fi
    ks_say "checking that every container is running, and healthy where it has a check"
    if (( restarted )); then ks_stack_verify all; else ks_stack_verify "${touched[@]}"; fi
    ks_stack_stay
    ks_took "kiwi-stack verify"
    ks_stack_ready; ks_took ks_stack_ready
    ks_stub_back
    ks_stack_leased "$restarted" "${touched[@]}"; ks_took ks_stack_leased
    # (held restarts: a part's own script waits with its container; `kiwi-stack held` runs them after it)
    ks_stack_units_after "$restarted"
    # what was just written, forced to the disk: after a power cut in the next minute the
    # stack's files would otherwise come back empty, and nothing would start
    sync -f "$KS_STACK_DIR" 2>/dev/null || sync
    # (for an update that made its backup while this ran: kiwi-stack update)
    mkdir -p "${KS_APPLIED%/*}" && touch "$KS_APPLIED"
    if [[ -n ${KS_PULL_MISSING[*]:-} ]]; then
        ks_not_up "cannot pull ${KS_PULL_MISSING[*]}, and this machine has no copy: the rest of the stack runs, what needs it waits for the next apply — is the registry reachable from this host?$(ks_waits_said " And ")"
    fi
    (( ${#KS_PULL_WAIT[@]} )) || rm -f "${KS_PENDING%/*}/pull-pending"       # (all here: also when something else is not well)
    ks_stack_verified
    if (( ${#KS_PULL_WAIT[@]} )); then ks_not_up "the next apply will try these images again: ${KS_PULL_WAIT[*]}$(ks_waits_said ". And ")"; fi
    ks_stack_old_images; ks_took ks_stack_old_images
    ks_say "stack is up in $KS_STACK_DIR — manage it with: sudo kiwi-stack start|stop|update|status|verify|logs"
    for url in "${KS_STACK_URLS[@]}"; do ks_say "  $url"; done
}

# docker, a stack that runs: `compose up` makes the containers anew whose settings or image changed, with those that live in
# their network, and leaves the rest as they run. It does not look into a file a container mounts: those restart after it,
# and what lives in the network of one that restarts comes after that one (it has no network otherwise). Until 0.9.87 every
# apply on docker took the whole stack down and up again.
ks_docker_look() { # SERVICE: "ID NETWORK RUNNING"
    local was
    # (for a container that is not there inspect prints an empty line, and that one would be read)
    was=$(docker inspect -f '{{.Id}} {{.HostConfig.NetworkMode}} {{.State.Running}}' "$1" 2>/dev/null) || was=''
    echo "${was:-- - false}"
}
ks_docker_made_anew() { # SERVICE: will `compose up` make this container anew? (one in another's network: ask for that one)
    local has want
    has=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.config-hash"}} {{.Image}} {{.Config.Image}}' "$1" 2>/dev/null) || return 1
    want=$(docker compose --file "$KS_STACK_DIR/docker-compose.yml" --profile kiwi-leased config --hash "$1" 2>/dev/null | awk '{print $2}') || true
    [[ -z $want || $want == "${has%% *}" ]] || return 0
    ks_docker_newer_image "$1"
}
ks_docker_newer_image() { # SERVICE: does the name of its image stand for another one than it runs?
    local has want image
    read -r has want < <(docker inspect -f '{{.Image}} {{.Config.Image}}' "$1" 2>/dev/null) || return 1
    image=$(ks_app_unit here docker "$KS_STACK_DIR" "$1" | ks_unit_image)
    want=$(docker image inspect -f '{{.Id}}' "${image:-$want}" 2>/dev/null) || return 1
    [[ $want != "$has" ]]
}
ks_docker_restart() { # SERVICE: docker's restart starts one that is stopped, too: not one whose app a restore has taken down (backup.sh,
    # take_down) since it was looked at. One at a time with that (kiwi-stack, in_turn)
    local f=${KS_STARTS_LOCK:-/run/kiwi-stack/starts.lock} rc=0
    mkdir -p "${f%/*}"
    {
        flock -w "${KS_STARTS_WAIT:-900}" 7 || return 1
        grep -qsxF -- "$1" "$KS_STACK_DIR"/kiwi/backup/not-back/* || docker restart "$1" >/dev/null 7>&- || rc=1
    } 7>"$f"
    return "$rc"
}
ks_docker_up() { # KS_TOUCHED names what changed, unless the whole stack has to start
    KS_DOCKER_WHOLE=0
    local s id net run due=() first=() then=() gone=" " failed=0 left=''
    declare -A was=() network=()
    local keep_network=" "
    KS_TOUCHED=()
    mapfile -t due < <(ks_stack_restart_due)
    local hold=0
    local -x KS_DOCKER_KEEP="${KS_IMAGES_WAITING[*]}"
    if [[ -n $KS_DOCKER_KEEP && -e $(ks_pending_whole) ]]; then
        KS_HELD=1 KS_WAIT_NETWORK=1
        ks_warn "The network change will wait until the missing images arrive. Apply again to fetch them."
        KS_HOLD_RESTARTS=1 ks_stack_tls_reload || true
        return 0
    fi
    if [[ ${KS_HOLD_RESTARTS:-0} == 1 && ${1:-} != held ]]; then hold=1; fi
    for s in "${KS_STACK_SERVICES[@]}"; do
        read -r id net run < <(ks_docker_look "$s"); was[$s]=$id
        # The running containers can still share a network that the new Compose file no longer names.
        if [[ -n $KS_DOCKER_KEEP && $id != - ]]; then
            if [[ $net == container:* ]]; then network[$s]=${net#container:}; else network[$s]=$id; fi
            [[ " $KS_DOCKER_KEEP " != *" $s "* ]] || keep_network+="${network[$s]} "
        fi
        # Also catch a newer image under the same name and settings from an interrupted apply.
        (( hold )) && [[ $id != - && " ${due[*]} ${KS_KEPT[*]} " != *" $s "* ]] || continue
        if [[ $net == container:* ]]; then ks_docker_newer_image "$s" || continue
        else ks_docker_made_anew "$s" || continue; fi
        due+=("$s")
    done
    for s in "${!network[@]}"; do
        [[ $keep_network == *" ${network[$s]} "* && " $KS_DOCKER_KEEP " != *" $s "* ]] || continue
        KS_DOCKER_KEEP+=" $s"
    done
    if (( hold )); then
        if [[ -e $(ks_pending_whole) ]]; then
            due=("${KS_STACK_SERVICES[@]}")
            KS_HELD=1 KS_WAIT_NETWORK=1
            ks_say "The network change and new services will wait for the update window."
        fi
        if (( ${#due[@]} )); then ks_stack_hold "${due[@]}"
        elif [[ -s $KS_PENDING || -n ${KS_KEPT_DUE[*]} || -n $KS_DOCKER_KEEP ]]; then KS_HELD=1; fi
        if [[ ! -e $(ks_pending_whole) ]]; then
            KS_DOCKER_NO_RECREATE=1 /usr/local/bin/kiwi-stack up ||
                ks_or_missing "Docker could not start the new services. Check kiwi-stack status and apply again."
        fi
        ks_stack_tls_reload "${due[@]}" || true
        return 0
    fi
    # a master's names lead to the other one before its VPN server or its DNS goes
    for s in "$KS_STACK_PREFIX-vpn-server" "$KS_STACK_PREFIX-pihole"; do
        [[ " $KS_DOCKER_KEEP " != *" $s "* ]] || continue
        [[ -n ${was[$s]:-} && ${was[$s]} != - ]] || continue
        if [[ " ${due[*]} " == *" $s "* ]] || if [[ $(ks_docker_look "$s") == *" container:"* ]]; then ks_docker_newer_image "$s"; else ks_docker_made_anew "$s"; fi; then
            ks_stack_leave "$s"; left=1; break
        fi
    done
    ks_say "the stack is running: making anew what has other settings or another image, restarting what reads a changed file (${due[*]:-nothing}), starting what is new"
    if ! KS_LEFT=$left /usr/local/bin/kiwi-stack up; then
        if [[ ${1:-} == held ]]; then ks_warn "docker compose up failed. Check the log and run kiwi-stack held again."; return 1
        elif [[ -n $KS_DOCKER_KEEP ]]; then ks_warn "Docker could not start every service. Apply again to fetch the missing images."; return 0
        elif [[ -n ${KS_PULL_MISSING[*]:-} ]]; then ks_or_missing "not all of the stack started"
        else ks_warn "docker compose up did not end well: the whole stack stops and starts"; KS_DOCKER_WHOLE=1; return 0; fi
    fi
    for s in "${KS_STACK_SERVICES[@]}"; do
        read -r id net run < <(ks_docker_look "$s")
        if [[ $id != "${was[$s]}" ]]; then KS_TOUCHED+=("$s")
        elif [[ $run == true && " ${due[*]} " == *" $s "* ]]; then
            if [[ " $KS_DOCKER_KEEP " == *" $s "* ]]; then KS_KEPT_DUE+=("$s"); continue; fi
            if [[ $net == container:* ]]; then then+=("$s"); else first+=("$s"); gone+="$id "; fi
        fi
    done
    for s in "${KS_STACK_SERVICES[@]}"; do
        read -r id net run < <(ks_docker_look "$s")
        [[ $run == true && $net == container:* && $gone == *" ${net#container:} "* && " ${then[*]} " != *" $s "* ]] && then+=("$s")
    done
    for s in "${first[@]}" "${then[@]}"; do
        ks_docker_restart "$s" || { ks_warn "$s did not restart — kiwi-stack logs $s"; failed=1; }
        [[ " ${KS_TOUCHED[*]} " == *" $s "* ]] || KS_TOUCHED+=("$s")
    done
    # a part that runs by its permission is in a profile no `up` starts: named here, made anew by ks_stack_leased
    for s in "${KS_STACK_LEASED[@]}"; do
        [[ " ${KS_TOUCHED[*]} " != *" $s "* ]] && ks_docker_made_anew "$s" && KS_TOUCHED+=("$s")
    done
    (( ! ${#KS_TOUCHED[@]} )) || ks_say "made anew, started or restarted: ${KS_TOUCHED[*]}"
    KS_HOLD_RESTARTS=0 ks_stack_tls_reload "${KS_TOUCHED[@]}" || failed=1
    (( failed )) || { ks_stack_restarted; rm -f "$(ks_pending_names)" "$(ks_pending_images)"; }
    return 0
}
ks_docker_held() { # kiwi-stack held: the stack as stack.env names it, and the files an apply left due
    KS_STACK_RUNTIME=docker KS_STACK_DIR=$STACK_DIR KS_STACK_PREFIX=$STACK_PREFIX KS_STACK_NAMES_VIEW=${STACK_NAMES_VIEW:-}
    read -r -a KS_STACK_SERVICES <<<"$STACK_SERVICES"
    read -r -a KS_STACK_LEASED <<<"${STACK_LEASED:-}"
    KS_LEASED_BEFORE=${STACK_LEASED:-}
    local rc=0
    ks_docker_up held || rc=1
    ks_stack_stay
    (( ! rc )) && [[ ! -s $KS_PENDING ]] || return 1
    ks_stack_leased 0 "${KS_TOUCHED[@]}"
    host_units restart --no-block
    rm -f "$(ks_pending_units)"
}
ks_docker_runs() { # is this a docker stack that runs, and nothing asks for a start of the whole?
    [[ $KS_STACK_RUNTIME == docker && ( ${KS_HOLD_RESTARTS:-0} == 1 || -n ${KS_IMAGES_WAITING[*]} || ! -e $(ks_pending_whole) ) ]] && (( ! ${KS_STACK_FROM_THE_START:-0} )) \
        && systemctl -q is-active kiwi-stack.service
}

# Only the stack changed (kiwi-server compared the rest of the role script with the one the last
# apply sent, `--stack-only`): the fleet's names in /etc/hosts, the stack's files and quadlets, the ufw
# rules that follow them, and what changed restarts. The machine's own steps (packages, users, units, the pull of new
# images) are the same as before and are left out: seconds instead of minutes.
ks_stack_parts_ready() {
    [[ -x /usr/local/bin/kiwi-stack && -f $KS_STACK_ENV ]] || { ks_say "no stack here yet: the whole role instead"; return 1; }
    [[ $(ks_env_read STACK_RUNTIME) == "$KS_STACK_RUNTIME" ]] || { ks_say "the container runtime changes: the whole role instead"; return 1; }
    ks_docker_ra
    local img
    for img in "${KS_STACK_IMAGES[@]}"; do ks_image_here "$img" || { ks_say "$img is missing. The whole role will run."; return 1; }; done
}
ks_stack_parts() {
    local restarted=0 touched=()
    KS_STACK_ONLY=1         # (no image is asked for: ks_ask_newer)
    ks_incoming_ra
    ks_stack_snapshot
    ks_say "only the stack changed: its names and files, and what changed restarts"
    ks_stack_hosts
    ks_stack_unpack
    ks_firewall_inner
    ks_reload all
    ks_stack_firewall
    ks_stack_units_before
    if ks_podman_network_due; then
        ks_podman_network_waits || restarted=1
    elif [[ $KS_STACK_RUNTIME == podman ]] && systemctl -q is-active kiwi-stack.service; then
        local changed=() svc failed=0
        mapfile -t changed < <(ks_stack_restart_due)
        ks_stack_names_now; changed+=("${KS_NAMES_FAILED[@]}")
        ks_stack_images_now "${changed[@]}"; changed+=("${KS_IMAGES_MOVED[@]}")
        ks_say "restarting what changed (${changed[*]:-nothing}), starting what is new"
        KS_RELOADED=1 /usr/local/bin/kiwi-stack up || ks_or_missing "the stack did not start — journalctl -u kiwi-stack"
        if ks_stack_hold "${changed[@]}"; then failed=1; else touched=("${changed[@]}"); fi      # (held: the list of what waits stays)
        (( failed )) || ks_stack_leave "${changed[@]}"
        (( failed )) || for svc in "${changed[@]}"; do
            [[ -e ${KS_SLEEPING:-/run/kiwi-stack/sleeping}/$svc ]] && continue
            [[ $svc == *-tang-* && -e ${KS_RINGS_STOPPED:-/etc/kiwi/rings-stopped}/${svc#*-tang-} ]] && continue
            if [[ " ${KS_STACK_LEASED[*]:-} " == *" $svc "* ]]; then
                systemctl try-restart "$svc.service" || { ks_warn "$svc did not restart — kiwi-stack logs $svc"; failed=1; }
                continue
            fi
            systemctl restart "$svc.service" || { ks_warn "$svc did not restart — kiwi-stack logs $svc"; failed=1; }
        done
        if (( ${#changed[@]} )); then ks_mesh_route_again; fi
        ks_stack_tls_reload "${changed[@]}" || failed=1      # new certificates, a new configuration: at once, held restarts or not
        (( failed )) || ks_stack_restarted
    elif ks_docker_runs; then
        ks_docker_up
        touched=("${KS_TOUCHED[@]}")
        restarted=$KS_DOCKER_WHOLE
    else
        restarted=1
    fi
    if (( restarted )); then
        ks_apply_whole
    fi
    ks_firewall_inner settled
    if [[ $KS_STACK_RUNTIME == docker ]]; then ks_resolved_restore; fi
    ks_say "checking that every container is running, and healthy where it has a check"
    if (( restarted )); then ks_stack_verify all; else ks_stack_verify "${touched[@]}"; fi
    ks_stack_stay
    ks_stack_ready
    ks_stub_back
    ks_stack_leased "$restarted" "${touched[@]}"
    # a part's own script on the machine (its sign-in set-up, its shared folders, a gateway's routes)
    # runs again when something of the stack changed: until 0.9.37 this path left them, and a
    # setting that such a script applies waited for the next full apply
    # (held restarts: a part's own script waits with its container; `kiwi-stack held` runs them after it)
    ks_stack_units_after "$restarted"
    sync -f "$KS_STACK_DIR" 2>/dev/null || sync
    mkdir -p "${KS_APPLIED%/*}" && touch "$KS_APPLIED"
    ks_stack_verified
    ks_stack_old_images
    return 0
}

# A bundle from a newer kiwi-modules can set something this kiwi-stack has never heard of. It was left out without a word (a
# container without its health check, a data folder made too late). Refused before anything is touched; a bundle from an
# older one leaves things out, and those have their defaults. In kiwi-server's role script both come from one release.
ks_bundle_known() { # STACK.SH
    local v own=${BASH_SOURCE[0]} unknown=()
    while read -r v; do
        grep -qw -- "$v" "$own" || unknown+=("$v")
    done < <(grep -oE '^KS_STACK_[A-Z0-9_]+' "$1" | sort -u)
    (( ! ${#unknown[@]} )) || ks_die "this bundle needs a newer kiwi-stack than the one installed here: it sets ${unknown[*]}, which this one does not know. Nothing was changed"
}

# The agent may pass its lock on, or keep it while it waits for us. Opening the file again and waiting on it would
# then wait for ourselves. An open file alone says nothing: the lock has to be on that very descriptor.
ks_apply_locked() { # FILE
    local pid=$BASHPID fd
    while (( pid )); do
        for fd in /proc/"$pid"/fd/*; do
            [[ $fd -ef $1 ]] && grep -q '^lock:.* FLOCK .* WRITE ' "/proc/$pid/fdinfo/${fd##*/}" 2>/dev/null && return 0
        done
        pid=$(awk '/^PPid:/ {print $2}' "/proc/$pid/status" 2>/dev/null) || break
    done
    return 1
}

ks_stack_standalone() { # DIR   — `kiwi-stack apply DIR`: a bundle without a role script
    local dir=$1
    [[ $EUID -eq 0 ]] || ks_die "this must run as root"
    [[ -f $dir/stack.sh ]] || ks_die "$dir is not a stack bundle (no stack.sh) — kiwi-modules render writes one"
    KS_BUNDLE_DIR=$(readlink -f "$dir")
    ks_bundle_known "$KS_BUNDLE_DIR/stack.sh"
    ks_with_lock ks_apply_bundle "$dir"
}
ks_with_lock() {
    local lock=${KS_APPLY_LOCK:-/run/kiwi-apply.lock}
    if command -v flock >/dev/null 2>&1 && ! ks_apply_locked "$lock"; then
        mkdir -p -- "$(dirname -- "$lock")"
        {
            if ! flock -n 8; then
                echo "kiwi-stack: waiting for another apply or update to finish" >&2
                flock -w "${KS_APPLY_LOCK_WAIT:-900}" 8 || { echo "kiwi-stack: try again when it is done" >&2; exit 75; }
            fi
            # Only this shell keeps the lock. A hook or even the log's tee can outlive the apply.
            ( exec 8>&-; "$@" )
        } 8>>"$lock"
    else
        "$@" 8>&-
    fi
}
ks_apply_bundle() { # DIR
    # shellcheck disable=SC1091
    . "$KS_BUNDLE_DIR/stack.sh"
    KS_OS=$(ks_detect_os)
    install -d -m 0700 "$KS_STATE_DIR"
    ks_log_open
    exec > >(tee -a "$KS_LOG") 2>&1
    ks_say "kiwi-stack $KS_VERSION — stack ${KS_STACK_MODULES[*]} on $KS_HOSTNAME from $KS_BUNDLE_DIR ($KS_OS)"
    ks_seed_ours "Nothing changed here."
    ks_incoming_ra
    local KS_RA_CHECKED=1
    trap 'ks_fail $? $LINENO "$BASH_COMMAND"' ERR
    set -E
    ks_apt_proxy quiet
    ks_trust_ca
    ks_silence || ks_warn "log: the known noise could not be checked"
    ks_stack_apply
    trap - ERR
    rm -f "$KS_FAILED"
    date -u +%FT%TZ > "$KS_STATE_DIR/stack.applied"
    ks_say "stack applied — log: $KS_LOG"
    ks_stack_waits
}

# ---- base -----------------------------------------------------------------------------
# the system's store of CA certificates: what update-ca-trust makes, and where that is not there the bundle of update-ca-certificates
KS_CA_TRUST=${KS_CA_TRUST:-/etc/pki/ca-trust}
KS_CA_BUNDLE=${KS_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}
ks_ca_whole() { # what programs read of the store is there and not empty (objsign-ca-bundle.pem may be)
    if [[ ! -d $KS_CA_TRUST/source/anchors ]]; then
        if [[ -s $KS_CA_BUNDLE ]]; then return 0; else return 1; fi
    fi
    [[ -s $KS_CA_TRUST/extracted/pem/tls-ca-bundle.pem ]] || return 1
    local empty
    empty=$(find "$KS_CA_TRUST/extracted" \( -name ca-bundle.trust.crt -o -path '*/directory-hash/*' \) -type f -size 0 -print -quit 2>/dev/null) || true
    [[ -z $empty ]]
}
ks_trust_ca() { # install the fleet CA (KS_FILES[ca_cert]) into the system trust store
    ks_has_file ca_cert || return 0
    # The trust store is made anew for a certificate it does not have yet: $mark holds the one it has. Until 0.9.86 every
    # apply made it anew (every bundle of certificates of the system written again). A run cut off before the store had it
    # leaves no mark, and the next one makes it. The store is on the disk before the mark is, and one that is empty all the
    # same is made anew: after a power cut CoreOS had the mark and every certificate with 0 bytes, and no image could be
    # pulled at any later apply (1 January 2027)
    local mark=$KS_STATE_DIR/ca.trusted sum wrote=0 held=0 store make
    sum=$(ks_fetch ca_cert /dev/stdout | sha256sum)
    if [[ -d $KS_CA_TRUST/source/anchors ]]; then
        ks_file ca_cert "$KS_CA_TRUST/source/anchors/kiwiCA.pem" 0644; wrote=$KS_WROTE
        make=update-ca-trust store=$KS_CA_TRUST/extracted
    elif [[ -d /usr/local/share/ca-certificates ]] || ks_is_debian; then
        ks_apt ca-certificates
        ks_file ca_cert /usr/local/share/ca-certificates/kiwiCA.crt 0644; wrote=$KS_WROTE
        make=update-ca-certificates store=${KS_CA_BUNDLE%/*}
    else
        return 0
    fi
    if (( ! wrote )) && [[ $(cat "$mark" 2>/dev/null || true) == "$sum" ]]; then held=1; fi
    if (( held )) && ks_ca_whole; then return 0; fi
    # (no mark while it is made: one that breaks off, or comes out empty, is made by the next apply)
    rm -f "$mark"
    if ! "$make" >/dev/null 2>&1 || ! ks_ca_whole || ! ks_sync "$store" -f; then
        ks_warn "the system's CA certificates could not be made: tried again at the next apply"
        return 0
    fi
    printf '%s\n' "$sum" > "$mark.new" && ks_replace "$mark.new" "$mark"
    if (( held )); then ks_say "the system's CA certificates were missing or empty: made again"
    else ks_say "fleet CA trusted (kiwiCA)"; fi
}

ks_base() {
    if [[ $(hostname) != "$KS_HOSTNAME" ]]; then
        hostnamectl set-hostname "$KS_HOSTNAME" 2>/dev/null || echo "$KS_HOSTNAME" > /etc/hostname
    fi
    timedatectl set-timezone "$KS_TIMEZONE" 2>/dev/null || true
    ks_apt_proxy quiet
    # (made before: looked at first, for apt reaches no https source with an emptied store)
    if [[ -e $KS_STATE_DIR/ca.trusted ]]; then ks_trust_ca; fi
    ks_apt_fresh
    ks_trust_ca
}

# network-online.target is satisfied before the resolver is (a first boot on
# Debian saw apt fail with "Temporary failure resolving" and go on without
# updates). Wait for names to resolve before the first apt or pull, two
# minutes at most; a timeout is a warning, the steps that follow retry anyway.
ks_wait_dns() {
    local i name
    for ((i = 0; i < 60; i++)); do
        for name in deb.debian.org quay.io registry.fedoraproject.org; do
            getent hosts "$name" >/dev/null 2>&1 && return 0
        done
        [[ $i -eq 0 ]] && ks_say "waiting for name resolution"
        sleep 2
    done
    ks_warn "names do not resolve after 120 s — going on; apt and pulls retry on their own"
}

ks_main() {
    [[ $EUID -eq 0 ]] || ks_die "this script must run as root (sudo bash $0)"
    if [[ -f $0 && $0 -ef ${BASH_SOURCE[-1]} ]]; then chmod 0600 "$0"; fi
    ks_with_lock ks_role_locked "$@"
}
ks_role_locked() {
    KS_OS=$(ks_detect_os)
    install -d -m 0700 "$KS_STATE_DIR" "$KS_STATE_DIR/backups"   # backups/: kiwi-server backup
    ks_log_open
    exec > >(tee -a "$KS_LOG") 2>&1
    ks_say "kiwi-server $KS_VERSION — role $KS_ROLE on $KS_HOSTNAME ($KS_OS, target $KS_TARGET)"
    if [[ -f $KS_MARKER && ${1:-} != --force && ( ${KS_STACK:-0} != 1 || ! -s ${KS_PENDING%/*}/pull-pending ) ]]; then
        ks_say "already applied on $(cat "$KS_MARKER") — run with --force to apply again"
        exit 0
    fi
    ks_seed_ours "Nothing changed here."
    if (( ${KS_STACK:-0} )); then
        ks_incoming_ra
        local KS_RA_CHECKED=1
    fi
    # a failed step names itself and leaves role.failed; a success removes it
    trap 'ks_fail $? $LINENO "$BASH_COMMAND"' ERR
    set -E
    # first: the reloads of systemd this apply makes are quiet already (a full apply and one of the stack alike)
    ks_silence || ks_warn "log: the known noise could not be checked"
    local a stack_only=0
    for a in "$@"; do [[ $a == --stack-only ]] && stack_only=1; done
    if (( stack_only )) && (( ${KS_STACK:-0} )) && [[ ! -s ${KS_PENDING%/*}/pull-pending ]] && ks_stack_parts_ready; then
        ks_stack_parts
    else
        ks_wait_dns
        ks_base
        ks_role_apply
        if [[ ${KS_STACK:-0} == 0 && -s $KS_STATE_DIR/ufw-id ]]; then KS_STACK_RUNTIME=none ks_firewall_open; fi
        if [[ ${KS_STACK:-0} == 0 && -f ${KS_INNER_FILE:-/etc/kiwi-server/inner.nft} ]]; then ks_firewall_inner; ks_reload; fi
        ks_post_script
    fi
    trap - ERR
    rm -f "$KS_FAILED"
    sync            # a role that says it is done is on the disk
    date -u +%FT%TZ > "$KS_MARKER"
    ks_say "role $KS_ROLE applied — log: $KS_LOG"
    ks_drop_script
    ks_stack_waits      # (last: all of it is done but that)
}

# the script carries every secret of this host: gone once it has done its work. Nothing reads it
# again (an apply sends a fresh copy; the version is in stack.env), and secrets do not stay on a
# disk. A role that failed keeps it, for the next boot's try. Only the copy kiwi-server put there,
# and only while it is this script: another apply that waits for the lock has put its own there
# since, and went on with 127 (`apply` of three machines at once, the simulated network, 25 Dec 2026)
KS_SELF=$(stat -c %d:%i -- "$0" 2>/dev/null || true)
ks_drop_script() {
    if [[ $(readlink -f "$0") != "$KS_STATE_DIR/role.sh" ]]; then
        chmod 0600 "$0" 2>/dev/null || true
    elif [[ -n $KS_SELF && $(stat -c %d:%i -- "$0" 2>/dev/null) == "$KS_SELF" ]]; then
        rm -f "$0"
    fi
}
