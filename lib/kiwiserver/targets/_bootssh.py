"""Boot SSH commands and disk prompts shared by boot image builders."""
import re

from ._boot import CONNECTED

CRYPTTAB = "/cryptroot/crypttab"
UNLOCK_PATH = "/usr/bin/kiwi-boot-unlock"


def _path(path):
    if not isinstance(path, str) or not re.fullmatch(r"/[a-zA-Z0-9._+/-]+", path) or ".." in path.split("/"):
        raise ValueError("Use an absolute device or file path.")
    return path


# Dropbear ignores the entire key on seeing an unknown option, including from=.
_RESTRICT = "no-agent-forwarding,no-X11-forwarding,no-pty,"
# Dropbear runs one fixed command. Only after cryptroot-unlock failed, look
# for its source in the initramfs itself. Never read the password here or
# guess which disk failed from a list of several encrypted volumes.
DEVICE = "kiwi-unlock-device"
DISK_SOURCE = r"""    case $src in
        UUID=?*) d=/dev/disk/by-uuid/${src#UUID=};;
        PARTUUID=?*) d=/dev/disk/by-partuuid/${src#PARTUUID=};;
        LABEL=?*) d=/dev/disk/by-label/${src#LABEL=};;
        /dev/?*) d=$src;;
"""
_DISK_CHECK = r"""
set -f; d=;
while read -r name src rest; do
    case $name in ''|'#'*) continue;; esac;
    [ x$d = x ] || exit;
@DISK_SOURCE@        *) exit;;
    esac;
done < @TABLE@;
[ x$d != x ] || exit;
if [ -e $d ]; then echo @DEVICE@ present; exit; fi;
case $d in
    /dev/mmcblk*) kind=mmc;;
    /dev/disk/*) kind=unknown;;
    *) kind=disk;;
esac;
echo @DEVICE@ missing $kind
""".replace("@DISK_SOURCE@", DISK_SOURCE)


def dropbear_command(crypttab=CRYPTTAB):
    # Dropbear's command option is one double-quoted string. The probe runs
    # in a subshell so its exit status cannot hide a failed unlock.
    probe = " ".join(_DISK_CHECK.replace("@DEVICE@", DEVICE).replace("@TABLE@", _path(crypttab)).split())
    return ("case $SSH_ORIGINAL_COMMAND in unlock) cryptroot-unlock;; *) echo %s; sleep 900; exit;; esac"
            " || { rc=$?; if [ -r %s ]; then ( %s ); fi; exit $rc; }" % (CONNECTED, crypttab, probe))


DROPBEAR_COMMAND = dropbear_command()


def dropbear_line(public, forwards=False, *, crypttab=CRYPTTAB):
    options = _RESTRICT + ("" if forwards else "no-port-forwarding,")
    return options + 'command="%s" %s' % (dropbear_command(crypttab), public)


def dropbear_controller(public, allowed=(), *, crypttab=CRYPTTAB):
    return dropbear_line(" ".join(str(public).split()[:2]), crypttab=crypttab)


def dropbear_opener(public, via_port):
    # No rule for one remote port. Local forwarding is off for all (-j).
    return _RESTRICT + 'command="echo %s; sleep 900" %s' % (CONNECTED, public)


def dropbear_options(port, host_key=None, forwards=False):
    options = "-p %d -s -j%s -T 3 -I 600" % (port, "" if forwards else " -k")
    return options + (" -r " + _path(host_key) if host_key else "")


def openssh_command(unlock=UNLOCK_PATH):
    return "case $SSH_ORIGINAL_COMMAND in unlock) exec %s;; *) echo %s; sleep 900;; esac" % (_path(unlock), CONNECTED)


OPENSSH_COMMAND = openssh_command()


def openssh_line(public, ports, allowed):
    options = ["restrict"]
    if ports:
        options.append("port-forwarding")
        options += ['permitlisten="127.0.0.1:%d"' % port for port in ports]
    options.append('command="%s"' % OPENSSH_COMMAND)
    if allowed:
        options.append('from="%s"' % ",".join(str(a) for a in allowed))
    return "%s %s" % (",".join(options), public)


def openssh_controller(public, allowed=(), *, unlock=UNLOCK_PATH):
    return 'restrict,%scommand="%s" %s' % ('from="%s",' % ",".join(str(a) for a in allowed) if allowed else "", openssh_command(unlock),
                                           " ".join(str(public).split()[:2]))


def openssh_opener(public, via_port):
    return 'restrict,port-forwarding,permitlisten="127.0.0.1:%d",command="echo %s; sleep 900" %s' % (via_port, CONNECTED, public)


SHADOW = "root:*:19000:0:99999:7:::"
SHADOW_PRE = "ExecStartPre=/bin/sh -c 'grep -q ^root: /etc/shadow || cat /etc/kiwi-shadow >> /etc/shadow'"


def sshd_config(keys, *, host_key=None, port=None, forwards=False):
    if keys != ".ssh/authorized_keys":
        _path(keys)
    listen = ("Port %d\n" % port if port else "") + ("HostKey %s\n" % _path(host_key) if host_key is not None else "")
    policy = "remote" if forwards else "no\nDisableForwarding yes\nPermitTTY no\nAllowUsers root"
    return listen + """PermitRootLogin forced-commands-only
AuthorizedKeysFile %s
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
X11Forwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
AllowTcpForwarding %s
GatewayPorts no
PermitTunnel no
PermitUserRC no
MaxAuthTries 3
MaxSessions 2
LoginGraceTime 20
ClientAliveInterval 15
ClientAliveCountMax 4
SyslogFacility AUTHPRIV
""" % (keys, policy)


ASK_DIR = "/run/systemd/ask-password"
REPLY = "/usr/lib/systemd/systemd-reply-password"
QUESTION = r"""id=$(sed -n 's/^Id=cryptsetup://p' "$q" 2>/dev/null); s=$(sed -n 's/^Socket=//p' "$q" 2>/dev/null)"""
MATCH = '[ -n "$id" ] && [ "$id" = "$1" ] && [ -S "$s" ]'


def reply(password, program, fmt="%s"):
    return f'printf {fmt} "${password}" | {program} 1 "$s"'


DISK_QUESTIONS = r"""askers() { ps -o pid,args 2>/dev/null | awk '/cryptsetup\/askpass|plymouth ask-for-password/ && !/awk/ {print $1}'; }
asked() {       # the disks whose password is asked for now
    local q
    if [ -d @ASK@ ]; then sed -n 's/^Id=cryptsetup://p' @ASK@/ask.* 2>/dev/null
    else for q in $(askers); do tr '\0' '\n' < "/proc/$q/environ" 2>/dev/null | sed -n 's/^CRYPTTAB_SOURCE=//p'; done; fi | sort -u
}
answer() {      # DISK: the key on stdin, to whoever asks for that disk's
    local q id s pass; pass=$(cat)
    if [ -d @ASK@ ]; then
        for q in @ASK@/ask.*; do
            @QUESTION@
            @MATCH@ && @REPLY@ && return 0
        done
    elif [ -p /lib/cryptsetup/passfifo ] && asked | grep -qxF "$1"; then      # (nobody reads it any more: the key waits for no other question)
        printf %s "$pass" | timeout 2 sh -c 'cat > /lib/cryptsetup/passfifo' && return 0
    fi
    return 1
}
""".replace("@ASK@", ASK_DIR).replace("@QUESTION@", QUESTION).replace("@MATCH@", MATCH).replace("@REPLY@", reply("pass", REPLY))


# in CoreOS's boot system: the LUKS password from stdin goes to whoever asks for it (systemd's password agents, as
# Clevis answers them too). Once: the same password twice is no better, and systemd counts the tries
_UNLOCK = r'''#!/bin/sh
# kiwi-server: the disk's LUKS password, from stdin
a=${KIWI_ASK:-@ASK@}; reply=${KIWI_REPLY:-@PROGRAM@}
IFS= read -r pw || [ -n "$pw" ] || { echo "@EMPTY@" >&2; exit 1; }
@SOURCE@given='' n=0
while [ $n -lt 90 ]; do
    n=$((n + 1)); asked=''
@FIND@
        [ "$s" != "$given" ] || { asked=$s; continue; }
        if [ -n "$given" ]; then echo "@WRONG@" >&2; exit 2; fi
        echo "@GIVEN@"
        @REPLY@ || { echo "@FAILED@" >&2; exit 1; }
        given=$s asked=$s
    done
    if [ -n "$given" ] && [ -z "$asked" ] && [ -e "${KIWI_ROOT:-@ROOT@}" ]; then echo "@OPEN@"; exit 0; fi
    sleep 1
done
if [ -n "$given" ]; then echo "@TIMEOUT@" >&2; else echo "@ABSENT@" >&2; fi
exit 3'''
GIVEN = "kiwi-unlock-given"

# Keep the server protocol verbatim. PCs also show these replies to a person.
_MESSAGES = {
    "@EMPTY@": ("no LUKS password came", "No disk password arrived."),
    "@WRONG@": ("the LUKS password does not open the disk", "The password did not open the disk."),
    "@FAILED@": ("systemd did not take the LUKS password", "The boot system could not take the disk password."),
    "@OPEN@": ("the disk is open", "The disk is open."),
    "@TIMEOUT@": ("the disk did not open within 90 s", "The disk did not open within 90 seconds."),
    "@ABSENT@": ("nothing asked for a LUKS password within 90 s", "The disk did not ask for a password within 90 seconds."),
}

# Servers have a single encrypted disk. A PC can also have other pending questions.
_FIRST = r"""    for f in "$a"/ask.*; do
        [ -f "$f" ] || continue
        grep -q '^Id=cryptsetup:' "$f" || continue
        s=$(sed -n 's/^Socket=//p' "$f")"""

# Block and character devices have separate number spaces. Ordinary files report 0:0.
_PC_SOURCE = r"""device() {
    info=$(LC_ALL=C stat -L -c '%F %t:%T' -- "$1" 2>/dev/null) || return 1
    case $info in
        'block special file '?*) echo "$info" ;;
        *) return 1 ;;
    esac
}
set -- @DEVICE@
"""
_PC_MATCH = '[ -n "$root" ] && [ -n "$id" ] && [ -S "$s" ] && [ "$(device "$id")" = "$root" ]'
_ROOT = r"""    found=
    root=$(device "$1") || root=
    case $root in *' 0:0') root= ;; esac
    for q in "$a"/ask.*; do
        [ -f "$q" ] || continue
        @QUESTION@
        @MATCH@ || continue
        [ -z "$found" ] || { echo "More than one question asks for the root disk." >&2; exit 1; }
        found=$q socket=$s
    done
    for q in "$found"; do
        [ -n "$q" ] || continue
        @QUESTION@
        @MATCH@ && [ "$s" = "$socket" ] || continue""".replace("@QUESTION@", QUESTION).replace("@MATCH@", _PC_MATCH)


def boot_unlock(source=None, mapper="/dev/mapper/root", *, ask=ASK_DIR, program=REPLY):
    """Reply once to the question for source and wait for its mapper to appear."""
    find = _FIRST if source is None else _ROOT
    script = _UNLOCK
    for token, (server, pc) in _MESSAGES.items():
        script = script.replace(token, server if source is None else pc)
    return (script.replace("@SOURCE@", _PC_SOURCE.replace("@DEVICE@", _path(source)) if source is not None else "")
            .replace("@ASK@", _path(ask)).replace("@PROGRAM@", _path(program)).replace("@ROOT@", _path(mapper))
            .replace("@FIND@", find).replace("@GIVEN@", GIVEN).replace("@REPLY@", reply("pw", '"$reply"', "'%s'")))
