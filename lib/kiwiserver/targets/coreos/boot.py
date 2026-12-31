"""The Dracut boot system shared by Fedora CoreOS and uCore."""
import hashlib

from .._boot import CONNECTED, removal_warning, self_unlock  # noqa: F401

NAME = "dracut"
SERVER = "sshd"
SSH_PORT = 22
SEPARATE_PORT = False
COMMAND = "case $SSH_ORIGINAL_COMMAND in unlock) exec /usr/bin/kiwi-boot-unlock;; *) echo %s; sleep 900;; esac" % CONNECTED


def authorized_line(host, public, forwards):
    from ... import unlock
    options = ["restrict"]
    if forwards:
        options.append("port-forwarding")
        options += ['permitlisten="127.0.0.1:%d"' % unlock.forwarded_ring(host, r)[1] for r in forwards]
    options.append('command="%s"' % COMMAND)
    allowed = host.cfg["unlock"].get("ssh_from") or []
    if allowed:
        options.append('from="%s"' % ",".join(str(a) for a in allowed))
    return "%s %s" % (",".join(options), public)


def controller_line(public, allowed=()):
    return 'restrict,%scommand="%s" %s' % ('from="%s",' % ",".join(str(a) for a in allowed) if allowed else "", COMMAND,
                                           " ".join(str(public).split()[:2]))


def opener_line(public, via_port):
    return 'restrict,port-forwarding,permitlisten="127.0.0.1:%d",command="echo %s; sleep 900" %s' % (via_port, CONNECTED, public)


def pq_kex(version):
    return True  # OpenSSH prefers a hybrid key exchange.


def ssh_nets(fleet, host):
    from ... import unlock
    out = [[fleet.mesh_default(), "VPN"]]
    lan = unlock._lan(host)
    if lan is not None and str(lan.network) != out[0][0]:
        out.append([str(lan.network), "Its LAN"])
    return out


# The same on CoreOS: dracut-sshd, layered, with a host key of its own since the boot
# partition is not encrypted and a config that allows nothing but forwarding in. stdin: the
# keys that may log in. Takes effect at the next boot.
# sshd refuses a key for an account it takes as locked, and the initramfs's /etc/shadow has
# no root in it. dracut will not overwrite that file, so the line goes in under another
# name and sshd's unit adds it at the start. `*` is no password at all, without being locked.
PREPARE_DRACUT_SSHD = r'''
set -eu
keys=$(cat)
# Set up with exactly this before (MARK: this script and the keys, as one fingerprint), and the boot
# system is still made with it: nothing to do. The steps below ask rpm-ostree four times, five
# seconds of every apply.
mf=/etc/kiwi-server/unlock-boot.mark
nx=$(next_deployment 2>/dev/null) || nx=
if [ -n "${MARK:-}" ] && [ "$(cat $mf 2>/dev/null)" = "$MARK" ] && [ -f /etc/ssh/dracut_ssh_host_ed25519_key.pub ] \
        && [ "$(cat /etc/dracut-sshd/authorized_keys 2>/dev/null)" = "$keys" ] && [ -s /etc/dracut-sshd/kiwi-sum ] \
        && case $(field "$nx" initramfs-args) in *"kiwi-boot-$(cat /etc/dracut-sshd/kiwi-sum)"*) true ;; *) false ;; esac; then
    deployment_state "$nx"
    booted_state "$(cat /etc/dracut-sshd/kiwi-sum)"
    echo boot-asis
    cut -d' ' -f1,2 /etc/ssh/dracut_ssh_host_ed25519_key.pub
    # KIWI_RELAY_SAY
    exit 0
fi
RING_TIMEOUT_FILES_HERE
d=/etc/dracut-sshd
mkdir -p $d; chmod 0700 $d
k=/etc/ssh/dracut_ssh_host_ed25519_key
[ -f $k ] || ssh-keygen -q -t ed25519 -N '' -f $k
changed=
if [ "$(cat $d/authorized_keys 2>/dev/null)" != "$keys" ]; then
    printf '%s\n' "$keys" > $d/authorized_keys; chmod 0600 $d/authorized_keys
    changed=1
fi
cat > $d/sshd_config.new <<'CONFIG'
PermitRootLogin forced-commands-only
AuthorizedKeysFile .ssh/authorized_keys
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
X11Forwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
AllowTcpForwarding remote
GatewayPorts no
PermitTunnel no
PermitUserRC no
MaxAuthTries 3
MaxSessions 2
LoginGraceTime 20
ClientAliveInterval 15
ClientAliveCountMax 4
SyslogFacility AUTHPRIV
CONFIG
if ! cmp -s $d/sshd_config.new $d/sshd_config; then mv $d/sshd_config.new $d/sshd_config; changed=1; else rm $d/sshd_config.new; fi
printf 'root:*:19000:0:99999:7:::\n' > $d/kiwi-shadow; chmod 0600 $d/kiwi-shadow
cat > $d/kiwi-boot-unlock.new <<'UNLOCK'
BOOT_UNLOCK_HERE
UNLOCK
chmod 0755 $d/kiwi-boot-unlock.new
if ! cmp -s $d/kiwi-boot-unlock.new $d/kiwi-boot-unlock; then mv $d/kiwi-boot-unlock.new $d/kiwi-boot-unlock; changed=1; else rm $d/kiwi-boot-unlock.new; fi
# KIWI_RELAY_PART
# (the unlock tunnel, backlog 209: sshd's start brings it along)
{ if [ -n "${relay:-}" ]; then printf '[Unit]\nWants=kiwi-relay.service\n\n'; fi
  cat <<'UNIT'
[Service]
ExecStartPre=/bin/sh -c 'grep -q ^root: /etc/shadow || cat /etc/kiwi-shadow >> /etc/shadow'
UNIT
} > $d/kiwi-sshd.conf.new
if ! cmp -s $d/kiwi-sshd.conf.new $d/kiwi-sshd.conf; then mv $d/kiwi-sshd.conf.new $d/kiwi-sshd.conf; changed=1; else rm $d/kiwi-sshd.conf.new; fi
# What goes in, as one word that the deployment itself names (its initramfs arguments): the files in /etc outlive a power cut that
# loses the deployment made from them, so they say nothing of what the boot system that runs has
sum=$(cat $d/authorized_keys $d/sshd_config $d/kiwi-shadow $d/kiwi-boot-unlock $d/kiwi-sshd.conf /etc/kiwi-curl/.curlrc \
    /etc/systemd/system/clevis-luks-askpass.service.d/kiwi.conf $k.pub | sha256sum | cut -c1-16)
[ -z "${relay:-}" ] || sum=$sum$(find /etc/kiwi-server/boot-relay $d/kiwi-relay.service -type f ! -name key | LC_ALL=C sort \
    | while read -r f; do echo "$f"; cat "$f"; done | sha256sum | cut -c1-16)
printf '%s\n' "$sum" > $d/kiwi-sum
# rpm-ostree does one thing at a time, and the automatic update check may be at work (it is,
# on a machine that was just installed): wait for it, ten minutes at most
ostree() {
    n=0
    until out=$(rpm-ostree "$@" 2>&1); do
        case $out in
            *"ransaction in progress"*|*"rpm-ostree cancel"*|*"is busy"*) ;;
            *) printf '%s\n' "$out" >&2; return 1 ;;
        esac
        n=$((n + 1))
        [ "$n" -lt 60 ] || { printf '%s\n' "$out" >&2; return 1; }
        sleep 10
    done
}
ostree install --idempotent --allow-inactive dracut-sshd
# the time limits for the rings, and the watchdog, go into the same initramfs. Files that
# rpm-ostree carried in the other way (initramfs-etc) come out first: it does not do both
rpm-ostree status --json 2>/dev/null | grep -q '"initramfs-etc"' && ostree initramfs-etc --untrack-all || true
more="--arg=--include --arg=/etc/kiwi-curl/.curlrc --arg=/etc/kiwi-curl/.curlrc"
more="$more --arg=--include --arg=/etc/systemd/system/clevis-luks-askpass.service.d/kiwi.conf --arg=/etc/systemd/system/clevis-luks-askpass.service.d/kiwi.conf"
w=/etc/systemd/system.conf.d/50-kiwi-watchdog.conf
[ ! -f $w ] || more="$more --arg=--include --arg=$w --arg=$w"
# the unlock tunnel (backlog 209): its client, key, masters and unit
inst="/usr/lib/systemd/systemd-reply-password grep sed sleep"
if [ -n "${relay:-}" ]; then
    inst="$inst ssh"
    more="$more --arg=--include --arg=/etc/kiwi-server/boot-relay --arg=/etc/kiwi-relay"
    more="$more --arg=--include --arg=$d/kiwi-relay.service --arg=/etc/systemd/system/kiwi-relay.service"
fi
now=$(rpm-ostree initramfs)
case $now in *"kiwi-boot-$sum"*) ;; *) changed=1 ;; esac
case $now in *kiwi-curl*) ;; *) changed=1 ;; esac
case $now in *50-kiwi-watchdog*) ;; *) [ ! -f $w ] || changed=1 ;; esac
case $now in *kiwi-relay*) [ -n "${relay:-}" ] || changed=1 ;; *) [ -z "${relay:-}" ] || changed=1 ;; esac
if printf '%s' "$now" | grep -q 'Initramfs regeneration: enabled'; then
    [ -z "$changed" ] || ostree initramfs --disable
fi
# shellcheck disable=SC2086
rpm-ostree initramfs | grep -q 'Initramfs regeneration: enabled' ||
    ostree initramfs --enable --arg=--include --arg=$d/kiwi-shadow --arg=/etc/kiwi-shadow \
        --arg=--include --arg=$d/kiwi-sshd.conf --arg=/etc/systemd/system/sshd.service.d/kiwi.conf \
        --arg=--include --arg=$d/kiwi-boot-unlock --arg=/usr/bin/kiwi-boot-unlock \
        --arg=--include --arg=$d/kiwi-sum --arg=/etc/kiwi-boot-$sum \
        --arg=--install --arg="$inst" $more
if [ -n "${MARK:-}" ]; then mkdir -p /etc/kiwi-server; printf %s "$MARK" > $mf; fi
# KIWI_RELAY_SAY
cut -d' ' -f1,2 $k.pub
deployment_state "$(next_deployment)"
booted_state "$sum"
'''

# CoreOS: the same time limits for the unlock in its initramfs, and the hardware watchdog
# there too (a machine that hangs before its disk is open is reset as well). Files under
# /etc that rpm-ostree carries into the initramfs; they take effect at the next boot.
RING_TIMEOUT_FILES = r'''
mkdir -p /etc/kiwi-curl /etc/systemd/system/clevis-luks-askpass.service.d
printf 'connect-timeout = 5\nmax-time = 20\n' > /etc/kiwi-curl/.curlrc
printf '[Service]\n# a ring that does not answer is given up on after seconds, not minutes\nEnvironment=CURL_HOME=/etc/kiwi-curl\n' \
    > /etc/systemd/system/clevis-luks-askpass.service.d/kiwi.conf
'''
# A machine without SSH in its initramfs: rpm-ostree carries the files in as they are
# (initramfs-etc). One with it regenerates its initramfs anyway and takes them in there
# (PREPARE_DRACUT_SSHD): rpm-ostree does not do both on one machine.
# in CoreOS's boot system: the LUKS password from stdin goes to whoever asks for it (systemd's password agents, as
# Clevis answers them too). Once: the same password twice is no better, and systemd counts the tries
BOOT_UNLOCK = r'''#!/bin/sh
# kiwi-server: the disk's LUKS password, from stdin
a=${KIWI_ASK:-/run/systemd/ask-password}; reply=${KIWI_REPLY:-/usr/lib/systemd/systemd-reply-password}
IFS= read -r pw || [ -n "$pw" ] || { echo "no LUKS password came" >&2; exit 1; }
given='' n=0
while [ $n -lt 90 ]; do
    n=$((n + 1)); asked=''
    for f in "$a"/ask.*; do
        [ -f "$f" ] || continue
        grep -q '^Id=cryptsetup:' "$f" || continue
        s=$(sed -n 's/^Socket=//p' "$f")
        [ "$s" != "$given" ] || { asked=$s; continue; }
        if [ -n "$given" ]; then echo "the LUKS password does not open the disk" >&2; exit 2; fi
        echo "kiwi-unlock-given"
        printf '%s' "$pw" | "$reply" 1 "$s" || { echo "systemd did not take the LUKS password" >&2; exit 1; }
        given=$s asked=$s
    done
    if [ -n "$given" ] && [ -z "$asked" ] && [ -e "${KIWI_ROOT:-/dev/mapper/root}" ]; then echo "the disk is open"; exit 0; fi
    sleep 1
done
if [ -n "$given" ]; then echo "the disk did not open within 90 s" >&2; else echo "nothing asked for a LUKS password within 90 s" >&2; fi
exit 3'''
GIVEN = "kiwi-unlock-given"
PREPARE_DRACUT_SSHD = (PREPARE_DRACUT_SSHD.replace("RING_TIMEOUT_FILES_HERE", RING_TIMEOUT_FILES.strip())
                       .replace("BOOT_UNLOCK_HERE", BOOT_UNLOCK))
# CoreOS: what the deployment that boots next holds, the first that rpm-ostree lists (a staged or pending one, else the booted one).
# The others, the booted one and the rollback, keep what they had until an OS update pushes them out: a look at the whole status
# found them too (the lab proofs of 26 Dec 2026). `status --jsonpath` (never with --json: rpm-ostree refuses both) answers an
# array of one, here on one line. No answer: said, and nothing done
NEXT_DEPLOYMENT = r'''
next_deployment() {
    next_got=$(rpm-ostree status --jsonpath '$.deployments[0]' 2>/dev/null | tr -d ' \n') || next_got=
    case $next_got in
        '[{'*'"booted":'*'}]') printf '%s' "$next_got" ;;
        *) echo "rpm-ostree did not say what its next boot holds (status --jsonpath)" >&2; return 1 ;;
    esac
}
field() { printf '%s' "$1" | sed -n "s/.*\"$2\":\[\([^]]*\)\].*/\1/p"; }
# A staged change, or no answer, says nothing about the running boot system.
deployment_state() {
    case $1 in *'"booted":true'*) ;; *) echo boot-pending ;; esac
}
# ...the deployment that runs does, by its own arguments: an OS update is staged for weeks on a machine nobody restarts.
# SUM: its boot system has exactly this Boot SSH ("boot-running"), or an older one. Without it: "boot-clean", it has none
booted_state() {
    for booted_n in 0 1 2 3 4; do
        booted_got=$(rpm-ostree status --jsonpath "\$.deployments[$booted_n]" 2>/dev/null | tr -d ' \n') || return 0
        case $booted_got in '[{'*'"booted":true'*'}]') break ;; '[{'*'}]') booted_got= ;; *) return 0 ;; esac
    done
    [ -n "$booted_got" ] || return 0
    booted_args=$(field "$booted_got" initramfs-args)
    if [ -n "${1:-}" ]; then
        case $booted_args in *"kiwi-boot-$1"[!0-9a-f]*|*"kiwi-boot-$1") echo boot-running ;; *kiwi-boot-*) echo boot-older ;; esac
    else
        case $(field "$booted_got" requested-packages)$booted_args in *'"dracut-sshd"'*|*kiwi-boot-*) ;; *) echo boot-clean ;; esac
    fi
}
'''
PREPARE_DRACUT_SSHD = NEXT_DEPLOYMENT + PREPARE_DRACUT_SSHD
RING_TIMEOUTS_COREOS = "set -eu" + RING_TIMEOUT_FILES + NEXT_DEPLOYMENT + r'''
set -- --track /etc/kiwi-curl/.curlrc --track /etc/systemd/system/clevis-luks-askpass.service.d/kiwi.conf
[ -f /etc/systemd/system.conf.d/50-kiwi-watchdog.conf ] && set -- "$@" --track /etc/systemd/system.conf.d/50-kiwi-watchdog.conf
# already in the next boot's: carried in (initramfs-etc), or taken in by its own regeneration (Boot SSH's)
nx=$(next_deployment) || { echo unknown; exit 0; }
have=
case $(field "$nx" initramfs-etc) in *kiwi-curl*) have=1 ;; esac
case $nx in *'"regenerate-initramfs":true'*) case $(field "$nx" initramfs-args) in *kiwi-curl*) have=1 ;; esac ;; esac
if [ -z "$have" ]; then
    n=0
    until out=$(rpm-ostree initramfs-etc "$@" 2>&1); do
        case $out in
            *"ransaction in progress"*|*"rpm-ostree cancel"*|*"is busy"*) ;;
            *) printf '%s\n' "$out" >&2; exit 1 ;;
        esac
        n=$((n + 1)); [ "$n" -lt 60 ] || { printf '%s\n' "$out" >&2; exit 1; }
        sleep 10
    done
    echo updated
fi
'''

# rpm-ostree does one thing at a time and refuses the next. A machine from a starter stick a few weeks old installs its first
# update in its first minutes, which is when it is taken into the network: "Transaction in progress", and it failed (the lab,
# 16 Dec 2026). Fifteen minutes are more than an update takes
OSTREE_WAITS = r'''
ostree_waits() {
    local n=0 out
    until out=$(rpm-ostree "$@" 2>&1); do
        case $out in *"ransaction in progress"*) ;; *) printf '%s\n' "$out" >&2; return 1 ;; esac
        [ "$n" -lt "${KIWI_OSTREE_TRIES:-180}" ] || { printf '%s\n' "$out" >&2; return 1; }
        [ "$n" -gt 0 ] || echo "it installs a system update just now: waiting for it" >&2
        n=$((n + 1)); sleep "${KIWI_OSTREE_SLEEP:-5}"
    done
}
'''

# CoreOS: the network in the initramfs, which only an install with a Tang binding asked for (its Ignition kargs): bound
# later, the disk waited for its LUKS password at every boot, its Tang servers never reached (the lab's power cut,
# 9 Dec 2026). stdin: the kargs, a line each (coreos._unlock_kargs). An ip= the machine has already stays as it is.
# stdout: "updated" when kargs were added (they hold from the next boot on).
BOOT_NETWORK_COREOS = OSTREE_WAITS + r'''
set -e
cur=" $(rpm-ostree kargs 2>/dev/null) "
add=()
while IFS= read -r k; do
    [ -n "$k" ] || continue
    case $k in ip=*) case $cur in *" ip="*) continue ;; esac ;; esac
    case $cur in *" $k "*) continue ;; esac
    add+=("--append-if-missing=$k")
done
if [ ${#add[@]} -gt 0 ]; then
    ostree_waits kargs "${add[@]}" >/dev/null
    # written now, not at the next clean shutdown: rpm-ostree stages the change, and a power cut threw it away (the
    # lab, 9 Dec 2026: the disk waited for its password again)
    ostree admin finalize-staged >/dev/null 2>&1 || true
    echo updated
fi
'''


def boot_network_kargs(host):
    """The kargs that bring up the network in a CoreOS machine's initramfs, as its install would have them (the same
    static address its settings give it, or DHCP)."""
    from . import install as coreos_t
    return coreos_t._unlock_kargs(host, [True])

# The same on CoreOS and uCore: the boot system rpm-ostree makes with dracut-sshd (PREPARE_DRACUT_SSHD) gives way to the
# image's own from the next boot on, and dracut-sshd, its keys, its host key and the tunnel go. RING_TIMEOUTS_COREOS carries
# Clevis's time limits in after it (rpm-ostree does not do both). stdout: "removed" when something went.
REMOVE_DRACUT_SSHD = OSTREE_WAITS + NEXT_DEPLOYMENT + r'''
set -eu
d=/etc/dracut-sshd k=/etc/ssh/dracut_ssh_host_ed25519_key r=@ON_MACHINE@ mf=/etc/kiwi-server/unlock-boot.mark
there= regen=
# what the next boot holds counts, not the rollback's (that has it until an OS update pushes it out). Not known: nothing done
nx=$(next_deployment) || exit 1
# (its own regeneration, which PREPARE_DRACUT_SSHD turned on: by its files there, or by what it took in)
case $nx in *'"regenerate-initramfs":true'*)
    if [ -e $d ] || case $(field "$nx" initramfs-args) in *kiwi-*) true ;; *) false ;; esac; then regen=1 there=1; fi ;;
esac
layered() { case $(field "$1" requested-packages) in *'"dracut-sshd"'*) true ;; *) false ;; esac; }
if layered "$nx"; then there=1; fi
for f in $d $k $k.pub $r $mf; do if [ -e "$f" ]; then there=1; fi; done
[ -n "$there" ] || { deployment_state "$nx"; booted_state; exit 0; }
if [ -n "$regen" ] && ! out=$(ostree_waits initramfs --disable 2>&1); then
    case $out in *"already disabled"*) ;; *) printf '%s\n' "$out" >&2; exit 1 ;; esac
fi
if layered "$nx"; then
    if ! out=$(ostree_waits uninstall dracut-sshd 2>&1); then
        case $out in *"not currently requested"*|*"not requested"*) ;; *) printf '%s\n' "$out" >&2; exit 1 ;; esac
    fi
fi
rm -rf "${d:?}" "${r:?}"; rm -f $k $k.pub $mf
echo removed
# another deployment, kept for a rollback, still has it in its boot system on /boot (the next one: no longer)
nx=$(next_deployment) || nx=
deployment_state "$nx"
[ -n "$nx" ] || exit 0
had() { tr -d ' \n' | grep -o '"requested-packages":\[[^]]*\]' | grep -c '"dracut-sshd"' || true; }
if [ "$(rpm-ostree status --json 2>/dev/null | had)" -gt "$(printf '%s' "$nx" | had)" ]; then echo "kept for a rollback"; fi
'''


def prepare(host, relay):
    from ... import bootrelay
    part, say = bootrelay.coreos_part(host, relay)
    return PREPARE_DRACUT_SSHD.replace("# KIWI_RELAY_PART", part).replace("# KIWI_RELAY_SAY", say)


def install_ssh(host, tgt, script, keys, images):
    from ... import remote
    # Leave early when this exact script and these keys were installed before.
    script = "MARK=%s\n" % hashlib.sha256(script.encode() + b"\0" + keys).hexdigest()[:32] + script
    return remote.run(tgt, script, keys), []


def remove(host, tgt, images, first=""):
    from ... import bootrelay, remote
    out = remote.run(tgt, first + REMOVE_DRACUT_SSHD.replace("@ON_MACHINE@", bootrelay.ON_MACHINE))
    removal_warning(host, out)
    return out, []


def removal_note(out):
    return " from its next boot on" + (
        "; its previous deployment, kept for a rollback, has it until the next OS update" if b"kept for a rollback" in out else "")


def network(host, tgt):
    from ... import remote, unlock
    return remote.run(tgt, BOOT_NETWORK_COREOS, ("\n".join(unlock.boot_network_kargs(host)) + "\n").encode())


def after_bind(host, tgt):
    from ... import util
    if b"updated" in network(host, tgt):
        util.say("%s: its boot brings up the network for its Tang servers from the next boot on" % host.name)


def timeouts(host, tgt):
    from ... import remote, util
    timeouts = remote.run(tgt, RING_TIMEOUTS_COREOS)
    if b"updated" in timeouts:
        util.say("%s: the unlock at boot gives a silent Tang server seconds, not minutes, from the next boot on" % host.name)
    elif b"unknown" in timeouts:
        util.warn("%s: rpm-ostree did not say what its next boot holds: Clevis's time limits stay as they are. The next apply "
                  "asks again" % host.name)


def ssh_installed(host):
    from ... import util
    util.say("%s: SSH in the initramfs comes with the next boot" % host.name)
