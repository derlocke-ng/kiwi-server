"""The unlock tunnel inside the boot image."""
from .._boot import RETRY

# CoreOS, uCore: dracut, with systemd. The client is OpenSSH's; kiwi-relay.service runs it until the system starts.
COREOS_RUN = r'''#!/bin/sh
# kiwi-server: the unlock tunnel (backlog 209, 18 Dec 2026). While the disk waits, this boot system dials the network's
# masters and offers its own SSH there on a port of its own; a phone or computer on the VPN reaches it through a master,
# which passes the bytes on and nothing else. kiwi-relay.service ends with the boot system.
d=/etc/kiwi-relay
dial() {        # MASTER ADDRESS SSH-PORT LISTEN PORT BOOT-PORT
    while :; do
        ssh -i $d/key -o IdentitiesOnly=yes -o UserKnownHostsFile="$d/hosts/$1" -o GlobalKnownHostsFile=/dev/null \
            -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 -o ExitOnForwardFailure=yes \
            -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -N -p "$3" -R "$4:$5:127.0.0.1:$6" "kiwi-relay@$2" < /dev/null
        echo "kiwi-relay: $1 again in @RETRY@ s"
        sleep @RETRY@
    done
}
while read -r m a p l lp bp; do
    [ -n "$bp" ] || continue
    dial "$m" "$a" "$p" "$l" "$lp" "$bp" &
done < $d/targets
wait
'''.replace("@RETRY@", str(RETRY))
COREOS_UNIT = """[Unit]
Description=kiwi-server: the unlock tunnel to the masters
DefaultDependencies=no
Wants=network-online.target
After=network-online.target
Conflicts=initrd-switch-root.target
Before=initrd-switch-root.target

[Service]
ExecStart=/bin/sh /etc/kiwi-relay/run
"""
# A part of unlock.PREPARE_DRACUT_SSHD, after `changed=` and with `d` its folder: sets `relay` when the boot system gets
# the tunnel (the script adds the files and OpenSSH's client to it then). stdout: "relay KEY". The mode of the image
# rpm-ostree builds is still to be looked at on a VM (the review of 18 Dec 2026).
COREOS_PART = r'''
# the unlock tunnel (backlog 209, 18 Dec 2026): this boot system dials the masters and offers its SSH there
r=@ON_MACHINE@
relay='' relay_key='@KEY@' relay_on='@ON@'
relay_put() {       # PATH MODE: stdin becomes PATH, unless it is that already
    cat > "$1.new"
    if cmp -s "$1.new" "$1"; then rm -f "$1.new"; else chmod "$2" "$1.new"; mv -f "$1.new" "$1"; changed=1; fi
}
if [ -n "$relay_key" ]; then
    mkdir -p $r; chmod 0700 $r
    if [ ! -s $r/key ]; then ssh-keygen -q -t ed25519 -N '' -C kiwi-relay -f $r/key; changed=1; fi
fi
if [ -n "$relay_on" ]; then
    relay=1
    relay_put "${r:?}/targets" 0600 <<'KIWI_EOF'
@TARGETS@KIWI_EOF
@HOSTS@    rm -f "${r:?}/known_hosts"
    relay_put "${r:?}/run" 0755 <<'KIWI_EOF'
@RUN@KIWI_EOF
    relay_put $d/kiwi-relay.service 0644 <<'KIWI_EOF'
@UNIT@KIWI_EOF
else
    rm -f "${r:?}/targets" "${r:?}/known_hosts" "${r:?}"/hosts/* "${r:?}/run" $d/kiwi-relay.service
fi
'''
# printed also when the script stops early (nothing changed): the key's line goes on record at every apply
COREOS_SAY = '[ ! -s @ON_MACHINE@/key.pub ] || echo "relay $(cut -d\' \' -f1,2 @ON_MACHINE@/key.pub)"'


def coreos_part(host, targets):
    """The tunnel's part of CoreOS's boot system set-up (unlock.PREPARE_DRACUT_SSHD): (files, say)."""
    from ...bootrelay import ON_MACHINE, _hosts_part, _targets_text, participants
    on = bool(targets)
    key = "1" if host.name in participants(host.fleet) else ""
    part = (COREOS_PART.replace("@ON_MACHINE@", ON_MACHINE).replace("@KEY@", key).replace("@ON@", "1" if on else "")
            .replace("@TARGETS@", _targets_text(targets)).replace("@HOSTS@", _hosts_part(host, targets) if on else "")
            .replace("@RUN@", COREOS_RUN).replace("@UNIT@", COREOS_UNIT))
    return part, COREOS_SAY.replace("@ON_MACHINE@", ON_MACHINE) if key else ""
