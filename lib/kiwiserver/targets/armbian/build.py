"""An encrypted board's image, built with Armbian's build framework (CRYPTROOT_ENABLE) on a
machine with Docker or Podman: `armbian.builder`. `control` is the machine with the network's control
node, a machine's name of the fleet is that machine (reached as every apply reaches it); anything else
is an SSH name as this computer's ssh knows it (a build machine of one's own). The owner, 7 Dec 2026:
every image is built by the network itself, not on a machine only he has.

The framework wants a privileged container; its own Docker mode also prunes the machine's images
and volumes, so it runs natively in a container of its own for each build (`kiwi-armbian-build-…`, Ubuntu
24.04) and nothing of the builder is removed. The builder gets the board's one-time disk key, on a
tmpfs inside the container and removed after the build (never on its disk; checked on sh3, 22 Nov
2026: in no log or file of the build), and public keys: the fleet admin's, for the boot system's SSH
(port 2222: kiwi-server's unlock key), where `kiwi-server unlock --manual` gives the one-time key at
the first start. With a
fixed address the boot system takes it too. The rest of the fleet comes over SSH: `adopt` with the
board's own login, then `apply`, which replaces the one-time key (luks.swap) and binds the rings.

Built on an x86 machine, the framework runs ARM programs through QEMU: their handlers are
registered with the builder's kernel (gone at its next restart).
"""
import contextlib
import glob
import hashlib
import ipaddress
import os
import re
import secrets
import shlex
import subprocess
import time

from . import wired
from ... import bootrelay, config, luks, util
from ...util import KiwiError
from . import boot

CONTAINER = "kiwi-armbian-build"
IMAGE = "docker.io/library/ubuntu:24.04"
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]

GUARD = r'''# The container has the builder's /dev (the framework needs its loop devices), and packages set up
# inside it give device nodes to groups by the container's numbers: /dev/kvm went to a group the
# builder does not have, and no virtual machine started there any more (sh3, 22 to 27 Nov 2026).
# So: who owns each node is noted before the container works and put back after.
dev_keep() { find "${KIWI_DEV:-/dev}" -maxdepth 1 \( -type c -o -type b \) -printf '%%U %%G %%m %%p\n' 2>/dev/null | sort -k4; }
dev_back() {    # $1: dev_keep's list from before
    local u g m p now n=0
    while read -r u g m p; do
        [ -n "$p" ] && [ -e "$p" ] || continue
        case ${p##*/} in tty*|console|ptmx) continue ;; esac     # terminals change hands with every login
        now=$(stat -c '%%u %%g %%a' "$p" 2>/dev/null) || continue
        [ "$now" = "$u $g $m" ] && continue
        docker exec "$c" sh -c 'chown "$1:$2" "$4" && chmod "$3" "$4"' sh "$u" "$g" "$m" "$p" && n=$((n + 1))
    done <<<"$1"
    [ "$n" = 0 ] || echo "armbian.builder: $n device node(s) of $(hostname) given back to their owners (a package in the build container had changed them)" >&2
}
'''

# on the builder: the framework's checkout at the ref, the container, its tools, the QEMU handlers
PREPARE = r'''
set -eu
w=%(dir)s; ref=%(ref)s; c=%(c)s
# The folder itself is the lock, also for a second controller. The builder keeps it until the last byte has gone out.
mkdir -p -m 700 -- "$w"
exec 9< "$w"
flock -n -E 75 9
# Losing ssh must not take the shell that waits for docker exec and removes the container with it. Even if that
# shell is killed, the container's own command ends when the lock goes, so --rm takes the tmpfs with it.
trap '' HUP PIPE
docker run -d --privileged --rm --name "$c" --tmpfs /secret:size=1m,mode=0700 -v /dev:/dev -v "$w:/armbian" %(image)s flock /armbian true >/dev/null 9<&-      # (podman's conmon would keep the lock)
trap 'docker stop "$c" >/dev/null || echo "warning: check whether the build container $c is still running on $(hostname)" >&2' EXIT
trap 'exit 1' INT TERM
src=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/armbian"}}{{.Source}}{{end}}{{end}}' "$c")
[ "$src" = "$w" ] || { echo "armbian.builder: the container $c builds in $src, not $w" >&2; exit 1; }
''' + GUARD + r'''(
before=$(dev_keep)
trap 'dev_back "$before"' EXIT
docker exec -i -e KIWI_REF="$ref" "$c" bash -s <<'IN'
set -eu
export DEBIAN_FRONTEND=noninteractive
# The device nodes here are the builder's. This rule file of systemd's packages gives them to groups by the container's own
# numbers, and while a build ran no virtual machine started on the builder (sh3, 28 Dec 2026). An empty one of its name wins.
mkdir -p /etc/tmpfiles.d && ln -sf /dev/null /etc/tmpfiles.d/static-nodes-permissions.conf
command -v update-binfmts >/dev/null && command -v qemu-aarch64-static >/dev/null && command -v git >/dev/null && command -v ssh-keygen >/dev/null || {
    apt-get update -q >/dev/null && apt-get install -y -q git openssh-client sudo curl ca-certificates locales qemu-user-static binfmt-support >/dev/null; }
# Ubuntu 24.04's QEMU has systemd's handler files only; the framework wants binfmt-support's
for a in arm aarch64; do
    [ "$(uname -m)" = "$a" ] && continue
    if [ ! -e /usr/share/binfmts/qemu-$a ]; then
        IFS=: read -r _ _name _type offset magic mask interp flags < <(grep -v '^#' /usr/lib/binfmt.d/qemu-$a.conf | head -1)
        { echo "package qemu-user-static"; echo "interpreter $interp"; echo "magic $magic"; echo "offset ${offset:-0}"
          echo "mask $mask"; echo "credentials yes"
          case "$flags" in *F*) echo "fix_binary yes" ;; *) echo "fix_binary no" ;; esac; echo "preserve yes"
        } > /usr/share/binfmts/qemu-$a
    fi
    [ -e /proc/sys/fs/binfmt_misc/qemu-$a ] || update-binfmts --import qemu-$a
done
# the framework's checkout, made here (git in the container: CoreOS has none) as the folder's owner on the
# builder, so that what is written there later as that user still can be
cd /armbian
as() { HOME=/tmp setpriv --reuid="$(stat -c %%u .)" --regid="$(stat -c %%g .)" --clear-groups -- "$@"; }
[ -d .git ] || { as git init -q . && as git remote add origin https://github.com/armbian/build; }
# `release`: the newest release branch (v26.11). Armbian's own images come from there, and its cache has the kernels. Its `main` is
# the development version: a board built from it on 27 Dec 2026 did not come up again after some restarts.
release=
if [ "$KIWI_REF" = release ]; then
    KIWI_REF=$(as git -c safe.directory=/armbian ls-remote --heads origin 'refs/heads/v[0-9][0-9].[0-9][0-9]' | sed -n 's|.*refs/heads/||p' | sort | tail -n 1)
    release=$KIWI_REF
    [ -n "$KIWI_REF" ] || { echo "armbian.builder: found no release branch at github.com/armbian/build" >&2; exit 1; }
fi
echo "armbian.builder: builds from $KIWI_REF of Armbian's build framework"
# FETCH_HEAD is what this fetch got, also for a full commit id with no branch or tag of its own.
if [ -n "$release" ]; then KIWI_REF="refs/heads/$release"; fi
as git -c safe.directory=/armbian fetch -q --depth 1 origin "$KIWI_REF"
as git -c safe.directory=/armbian -c advice.detachedHead=false checkout -q FETCH_HEAD
as mkdir -p userpatches/overlay
# Only the automatic choice can move. Remember the tip we fetched even if the branch advances.
if [ -n "$release" ]; then
    tip=$(as git -c safe.directory=/armbian rev-parse HEAD)
    echo "$release $tip" > /secret/release
fi
# The new board has no agent yet. Give its SSH server a key we can check
# before adoption. The private half only goes into RAM and the encrypted image.
mkdir /tmp/kiwi-overlay
mount -t tmpfs -o mode=0700 tmpfs /tmp/kiwi-overlay
cp -a userpatches/overlay/. /tmp/kiwi-overlay/
mount --bind /tmp/kiwi-overlay userpatches/overlay
mkdir userpatches/overlay/kiwi-setup
ssh-keygen -q -t ecdsa -b 256 -N "" -C kiwi-setup -f userpatches/overlay/kiwi-setup/host
IN
) >&2
docker exec "$c" cat /tmp/kiwi-overlay/kiwi-setup/host.pub
echo ready
'''

# what BUILD ends with where Armbian's cache has no kernel for this build and armbian.kernel_build does not allow compiling it
KERNEL_MISSING = 42

# Only after the builder says ready. A cut in any of the three files gives read an EOF, so no build takes a short password.
UPLOAD = r'''
for file in dropbear_authorized_keys customize-image.sh; do
    IFS= read -r -d '' text
    mode=0644; [ "$file" != customize-image.sh ] || mode=0755
    path="$w/userpatches/$file"
    printf %s "$text" > "$path" && chmod "$mode" "$path" || { echo "could not write $file on $(hostname)" >&2; exit 1; }
done
IFS= read -r -d '' key
printf %s "$key" | docker exec -i "$c" sh -c 'umask 077; cat > /secret/pass' || { echo failed; exit 1; }
unset key
'''

BUILD = r'''
set +e
set -u
c=%(c)s
''' + GUARD + r'''before=$(dev_keep)
# at a low priority: the builder is a machine of the network and goes on serving (a kernel build took its 16 cores, sh3, 26 Dec 2026).
# The framework takes itself for being in a container (/.dockerenv) and looks for the builder's loop nodes in /tmp/dev, as its own
# Docker mode mounts them: without, it removed /dev/loop0p2 as "stale" and gave up (its main of 26 Dec 2026). The same /dev there.
docker exec "$c" bash -c '
trap "rm -f /secret/pass" EXIT
mkdir -p /tmp/dev && { mountpoint -q /tmp/dev || mount --bind /dev /tmp/dev; } && cd /armbian || exit 1
pass=$(cat /secret/pass) || exit 1
printf -v colour "\033"
colour+="\[[0-9;:]*m"
# Every line of the framework is watched here, inside the container: a kernel it cannot fetch from the cache of Armbian (its line
# "Artifact is not available in remote cache [ ghcr.io/armbian/os/kernel-..." before "Kernel build starting", 26 Dec 2026) is
# hours of compiling, so the build stops there unless armbian.kernel_build allows it. Ending ssh or docker exec would leave it
# running: compile.sh and its children are a process group of their own, given TERM and time to clean up (its traps), and the
# builder gets its device nodes back after (dev_back).
attempt() {
    exec 3< <(CRYPTROOT_PASSPHRASE="$pass" exec setsid nice -n 15 ./compile.sh build "$@" 2>&1)
    pid=$!
    while IFS= read -r line <&3 || [[ -n $line ]]; do
        # A build can print its environment, even with a colour change in the middle of the password.
        shown=${line//"$pass"/********}
        while [[ $line =~ $colour ]]; do line=${line/"${BASH_REMATCH[0]}"/}; done
        if [[ $line == *"$pass"* ]]; then shown=${line//"$pass"/********}; fi
        printf "%%s\n" "$shown"
        [[ %(kernel_build)s == no && $line == *Artifact* ]] || continue
        if [[ $line == *"Artifact is not available in remote cache"*"ghcr.io/armbian/os/kernel-"* ]]; then
            kill -TERM -- "-$pid" 2>/dev/null
            for i in {1..600}; do kill -0 -- "-$pid" 2>/dev/null || break; sleep 0.1; done
            kill -KILL -- "-$pid" 2>/dev/null
            wait "$pid"
            return 42
        fi
    done
    wait "$pid"
    rc=$?
    [[ $rc == 42 ]] && rc=1         # (42 is the kernel not in the cache, KERNEL_MISSING, never an exit code of the framework)
    return "$rc"
}
framework() {
    HOME=/tmp setpriv --reuid="$(stat -c %%u .)" --regid="$(stat -c %%g .)" --clear-groups -- \
        git -c safe.directory=/armbian -c advice.detachedHead=false "$@"
}
release= commit= tried=1
if [[ -s /secret/release ]]; then read -r release commit < /secret/release || exit 1; fi
while :; do
    attempt "$@"
    rc=$?
    # (a kernel is missing for hours, not for weeks: 32 commits are enough)
    [[ $rc == 42 && -n $release && $((tried++)) -lt 32 ]] || break
    # Stay on this release. Deepen the shallow checkout in batches, never
    # following the side of a merge or refetching a moving branch name.
    if ! parent=$(framework rev-parse --verify -q "$commit^1"); then
        framework fetch -q --depth 32 origin "$commit" || exit 1
        parent=$(framework rev-parse --verify -q "$commit^1") || exit 42
    fi
    framework checkout -q --detach "$parent" || exit 1
    commit=$parent
    echo "Armbian has no kernel ready for that commit. The builder will try $commit on $release."
done
if [[ $rc == 0 && -n $release ]]; then
    echo "The image uses commit $commit from Armbian release branch $release."
fi
exit $rc
' build %(args)s
rc=$?
dev_back "$before"
# the one-time LUKS password out of the container also where the build inside was killed before its own rm
docker exec "$c" rm -f /secret/pass >/dev/null 2>&1 || true
exit $rc
'''


# Keep draining the build's log if ssh goes away: docker exec must wait for compile.sh. Only the name, sum and image
# go to stdout. A previous build can have left an image of the same board here, even under the same name.
FETCH = r'''
images() { stat -c '%%z %%n' "$w"/output/images/*.img.xz 2>/dev/null || true; }
had=$(images)
(
%(build)s
) 2>&1 | { cat >&2 || cat >/dev/null; }
rc=${PIPESTATUS[0]}
[ "$rc" = 0 ] || exit "$rc"
candidates=$(ls -t "$w"/output/images/*.img.xz | grep -iF -- %(board)s | grep -F -- '-crypt_' || true)
while IFS= read -r src; do
    [ -n "$src" ] || continue
    grep -Fxq -- "$(stat -c '%%z %%n' "$src")" <<<"$had" && continue
    echo "$src"
    echo "$(awk 'NF { print $1; exit }' "$src.sha" 2>/dev/null || true)"
    cat "$src"
    break
done <<<"$candidates"
'''


# the container runtime the builder has. A machine of the fleet says which one its stack runs under (stack.env, as careful.py
# reads it): a machine can have both programs (uCore) with only one of them running (26 Dec 2026: the first real board's build
# took docker on a Podman machine and ended at once, "failed to connect to the docker API"). Elsewhere, and where that one
# does not answer: the one that answers, Docker first.
RUNTIME = ('KIWI_RT=; rt=$(sed -n "s/^STACK_RUNTIME=//p" "${KIWI_STACK_ENV:-/etc/kiwi-server/stack.env}" 2>/dev/null)\n'
           'for r in $rt docker podman; do\n'
           '    command -v "$r" >/dev/null 2>&1 && "$r" info >/dev/null 2>&1 && { KIWI_RT=$(command -v "$r"); break; }\n'
           'done\n'
           '[ -n "$KIWI_RT" ] || { echo "armbian.builder: no docker or podman that runs on $(hostname)" >&2; exit 1; }\n'
           'docker() { command "$KIWI_RT" "$@"; }\n')


class Builder:
    """Where the image is built: (the ssh command before the remote command, a name to say, how the
    remote command runs: as root for a machine of the fleet)."""

    def __init__(self, host):
        name = str(host.cfg["armbian"]["builder"])
        fleet = host.fleet
        machine = None
        if name == "control":
            found = [h for h in fleet.hosts.values() if "control" in _modules(h)]
            if len(found) != 1:
                raise KiwiError("%s: armbian.builder: control, but %s" % (host.name, "no machine has the control app"
                                if not found else "several have it: name one"))
            machine = found[0]
        elif name in fleet.hosts:
            machine = fleet.hosts[name]
        if machine is not None:
            from ... import remote
            self.argv, self.name, self.root = ["ssh"] + remote.ssh_opts() + [remote.reach(machine)], machine.name, True
        else:
            self.argv, self.name, self.root = list(SSH) + [name], name, False

    def run(self, command):
        """A command line for the builder: as root on a machine of the fleet."""
        return self.argv + (["sudo sh -c " + shlex.quote(command)] if self.root else [command])


def _modules(h):
    """A machine's parts: as resolved, else (its role not resolved here) as its block lists them."""
    mods = list(getattr(h, "modules", None) or [])
    if not mods:
        block = h.cfg.get(h.role) if isinstance(h.cfg.get(h.role), dict) else {}
        mods = list((block or {}).get("modules") or [])
    return mods


def customize(host):
    """userpatches/customize-image.sh: with a fixed address, the boot system takes it (the first
    unlock at a known address); root takes the fleet admin's key, so `adopt` needs no password,
    and Armbian's first-login questions are skipped (adopt locks root's password). Nothing secret."""
    net = host.cfg.get("network") or {}
    lines = ["#!/bin/bash", "# kiwi-server: for %s" % host.name, "set -e", bootrelay.DEBIAN_PRIVATE]
    for path, (text, mode) in wired.files(host).items():
        lines.append("mkdir -p %s\nrelay_put %s %04o <<'KIWI_EOF'\n%sKIWI_EOF" % (os.path.dirname(path), path, mode, text))
    if host.cfg["armbian"].get("builder"):
        # Armbian regenerates /etc/ssh/ssh_host_* at first boot. Keep its Ed25519
        # key (also used for certificates) and RSA key alongside the image key.
        lines.append("""install -d /etc/kiwi-server /etc/ssh/sshd_config.d
install -m 0600 /tmp/overlay/kiwi-setup/host /etc/kiwi-server/setup_host_key
grep -qi '^Include /etc/ssh/sshd_config.d/' /etc/ssh/sshd_config || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
cat > /etc/ssh/sshd_config.d/05-kiwi-host.conf <<'KEYS'
HostKey /etc/kiwi-server/setup_host_key
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
KEYS""")
    pub = host.fleet.resolve_path("secrets/admin_ed25519.pub")
    if os.path.isfile(pub):
        key = " ".join(util.read_text(pub).split()[:2])
        lines += ["install -d -m 0700 /root/.ssh", "echo %s >> /root/.ssh/authorized_keys" % shlex.quote(key),
                  "chmod 0600 /root/.ssh/authorized_keys", "rm -f /root/.not_logged_in_yet"]
    if not net.get("dhcp", True) and net.get("address"):
        iface = ipaddress.ip_interface(str(net["address"]))
        gw = str(net.get("gateway") or "")
        dev = str(net.get("interface") or "")       # a board with two ports: the one with the cable (eth0, eth1)
        arg = "ip=%s::%s:%s:%s:%s:off" % (iface.ip, gw, iface.network.netmask, host.hostname.split(".")[0], dev)
        lines.append("sed -i '/^extraargs=/d' /boot/armbianEnv.txt")
        lines.append("echo 'extraargs=%s' >> /boot/armbianEnv.txt" % arg)
        # the system takes the same address from its first start, on that port (any Ethernet port
        # without one), before netplan's DHCP (10-netplan-*): no lease, no hunt for its address
        # Not a phone on a USB cable (backlog 411): one "!" at the front turns the whole list round. cdc_ether and cdc_ncm are some
        # phones' too, and real network cards': those stay in
        dns = "".join("DNS=%s\\n" % d for d in config.dns_servers(net))
        unit = ("# kiwi-server: the fixed address of this machine, as the fleet file says (network.address)\\n"
                "[Match]\\nName=%s\\n\\n[Network]\\nAddress=%s\\nGateway=%s\\n%sDHCP=no\\n"
                % (dev or "e*\\nDriver=!rndis_host ipheth", iface, gw, dns))
        lines.append("install -d /etc/systemd/network")
        lines.append("printf '%s' > /etc/systemd/network/05-kiwi-static.network" % unit)
    # Some releases already made the boot image. Later builds also run the installed hook.
    lines.append("if compgen -G '/boot/initrd.img-*' >/dev/null; then update-initramfs -u -k all; fi")
    return "\n".join(lines) + "\n"


def compile_args(cfg):
    return " ".join("%s=%s" % (k, shlex.quote(str(v))) for k, v in (
        ("BOARD", cfg["board"]), ("BRANCH", cfg.get("branch") or "current"), ("RELEASE", cfg.get("release") or "trixie"),
        ("BUILD_MINIMAL", "yes" if (cfg.get("variant") or "minimal") == "minimal" else "no"), ("BUILD_DESKTOP", "no"),
        ("KERNEL_CONFIGURE", "no"), ("CRYPTROOT_ENABLE", "yes"), ("CRYPTROOT_PARAMETERS", "--pbkdf pbkdf2 " + luks.FORMAT_OPTIONS), ("CRYPTROOT_SSH_UNLOCK", "yes"),
        # an .img.xz with its SHA-256 beside it: what image writers take (balenaEtcher, Raspberry Pi Imager, GNOME Disks,
        # xzcat | dd), a third of the size to download to a phone or PC (backlog 539)
        ("CRYPTROOT_SSH_UNLOCK_PORT", str(boot.SSH_PORT)), ("PREFER_DOCKER", "no"), ("COMPRESS_OUTPUTIMAGE", "sha,xz")))


def check_builder_dir(host):
    why = config.armbian_builder_problem(host.cfg["armbian"].get("builder_dir"))
    if why:
        raise KiwiError("%s: %s" % (host.name, why))


def image(host, out_img):
    """Build the board's encrypted image on its builder and fetch it to `out_img` (an .img.xz), its SHA-256 checked against
    the one the framework wrote beside it."""
    check_builder_dir(host)
    cfg = host.cfg["armbian"]
    builder, wdir = Builder(host), str(cfg.get("builder_dir") or "/var/tmp/kiwi-armbian-build").rstrip("/") or "/"
    if not cfg.get("board"):
        raise KiwiError("%s: armbian.board is needed to build its disk image" % host.name)
    build = CONTAINER + "-" + secrets.token_hex(12)
    kernel = cfg.get("kernel_build") is True
    board = str(cfg["board"]).lower()
    q = {"dir": shlex.quote(wdir), "ref": shlex.quote(str(cfg.get("build_ref") or "release")), "c": build, "image": IMAGE,
         "args": compile_args(cfg), "kernel_build": "yes" if kernel else "no", "board": shlex.quote("_" + board + "_")}
    util.say("%s: preparing Armbian's build framework on %s (%s)" % (host.name, builder.name, wdir))
    script = RUNTIME + PREPARE % q + UPLOAD + FETCH % dict(q, build=BUILD % q)
    with subprocess.Popen(builder.run("bash -c " + shlex.quote(script)), stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        ready = p.stdout.readline()
        public = ""
        if ready.startswith(b"ecdsa-sha2-nistp256 "):
            public = " ".join(ready.decode().split()[:2])
            ready = p.stdout.readline()
        if ready != b"ready\n":
            p.stdin.close()
            if p.wait() == 75:
                raise KiwiError("%s: a build is already running on %s" % (host.name, builder.name))
            raise KiwiError("%s: the builder %s is not ready" % (host.name, builder.name))
        from ... import unlock
        keys = unlock.authorized_line(host)      # kiwi-server's unlock key, as apply writes it later (22 Nov 2026: the admin's was refused)
        key = luks.install_key(host)             # the one-time key: the first apply replaces it
        try:
            p.stdin.write(("\0".join((keys.rstrip("\n") + "\n", customize(host), key)) + "\0").encode())
            p.stdin.close()
        except BrokenPipeError:
            raise KiwiError("%s: the one-time LUKS password did not reach the build container on %s" % (host.name, builder.name))
        util.say("%s: building its encrypted disk image on %s (%s)" % (host.name, builder.name, "minutes, or hours where Armbian has no "
                 "kernel ready" if kernel else "minutes"))
        src = p.stdout.readline().decode(errors="replace").strip()
        if src == "failed":
            raise KiwiError("%s: the one-time LUKS password did not reach the build container on %s" % (host.name, builder.name))
        if not src:
            rc = p.wait()
            if rc == KERNEL_MISSING:
                raise KiwiError("%s: Armbian has no kernel ready for this build, so choose an older Build version under Armbian "
                                "in Settings or turn on Build kernel (this can take hours on %s)." % (host.name, builder.name))
            if rc == 0:
                raise KiwiError("%s: no encrypted disk image of %s in %s/output/images" % (host.name, board, wdir))
            raise KiwiError("%s: Armbian's build failed on %s (its log: %s/output/logs)" % (host.name, builder.name, wdir))
        want = p.stdout.readline().decode(errors="replace").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", want):
            p.kill()            # (the image itself comes next)
            raise KiwiError("%s: nothing to compare the disk image with: no SHA-256 in the build's .sha file on %s" % (host.name, builder.name))
        util.say("%s: fetching %s" % (host.name, os.path.basename(src)))
        os.makedirs(os.path.dirname(out_img), exist_ok=True)
        digest = hashlib.sha256()
        part = out_img + "." + build + ".part"
        for old in glob.glob(glob.escape(out_img) + ".*.part"):     # (of a computer that stopped in the middle of a fetch)
            with contextlib.suppress(OSError):
                if time.time() - os.path.getmtime(old) > 86400:
                    os.unlink(old)
        try:
            with os.fdopen(os.open(part, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as fh:
                for chunk in iter(lambda: p.stdout.read(1 << 20), b""):
                    digest.update(chunk)
                    fh.write(chunk)
                rc = p.wait()
        except BaseException:           # a full disk here, a job that was ended
            with contextlib.suppress(OSError):
                os.unlink(part)
            raise
    if rc != 0 or digest.hexdigest() != want:
        os.unlink(part)
        raise KiwiError("%s: the disk image could not be fetched from %s%s" % (
            host.name, builder.name, "" if rc else ": its SHA-256 is not the one the build wrote"))
    os.chmod(part, 0o600)
    if public:
        util.write_text(luks._path(host.fleet, host.name, "host"), public + "\n", 0o600)
    os.replace(part, out_img)
    size = os.path.getsize(out_img)
    util.say("%s: its disk image is ready, %s (%d MB, SHA-256 %s)" % (host.name, os.path.basename(out_img), size >> 20, digest.hexdigest()))
    from ... import addflow          # (the lines Image ready shows after it, built once: addflow.BOARD_STEPS)
    util.say(util.do("%s: %s" % (host.name, " ".join(addflow.BOARD_STEPS)),
                     "%s: write it to its SD card (balenaEtcher, or xzcat %s | sudo dd of=/dev/sdX bs=4M conv=fsync); at its first "
                     "start its initramfs asks for the LUKS password in %s: kiwi-server unlock <network> %s --manual, then "
                     "kiwi-server next <network> %s sets it up" % (host.name, os.path.basename(out_img), luks.once_file(host),
                                                                   host.name, host.name)))
    return out_img
