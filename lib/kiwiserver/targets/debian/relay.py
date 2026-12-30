"""The unlock tunnel inside the boot image."""
from .._boot import RETRY

# Debian, Armbian: initramfs-tools. The client is dropbear's own (dropbear-bin, which dropbear-initramfs needs). Busybox sh.
DEBIAN_HOOK = r'''#!/bin/sh
# kiwi-server: the unlock tunnel's client, key and masters into the boot system (backlog 209, 18 Dec 2026)
[ "$1" = prereqs ] && exit 0
. /usr/share/initramfs-tools/hook-functions
s=/etc/kiwi-server/boot-relay
[ -s $s/targets ] && [ -s $s/key ] || exit 0
copy_exec /usr/bin/dbclient /bin
mkdir -p "$DESTDIR/etc/kiwi-relay"
cp -p "$s/key" "$s/targets" "$DESTDIR/etc/kiwi-relay/"
cp -pR "$s/hosts" "$DESTDIR/etc/kiwi-relay/"
'''
DEBIAN_PREMOUNT = r'''#!/bin/sh
# kiwi-server: the unlock tunnel (backlog 209, 18 Dec 2026). While the disk waits, this boot system dials the network's
# masters and offers its own SSH there on a port of its own; a phone or computer on the VPN reaches it through a master,
# which passes the bytes on and nothing else. init-bottom/kiwi-relay ends it before the system starts.
[ "$1" = prereqs ] && exit 0
d=/etc/kiwi-relay
run=/run/kiwi-relay
[ -s $d/targets ] && [ -s $d/key ] || exit 0
mkdir -p $run
way_out() {     # a default route: shell only, the boot system may have no awk
    while read -r _i dest _rest; do [ "$dest" = 00000000 ] && return 0; done < /proc/net/route
    return 1
}
dial() {        # MASTER ADDRESS SSH-PORT LISTEN PORT BOOT-PORT
    # each master its own known_hosts: dbclient looks a key up by the address alone
    mkdir -p "$run/$1/.ssh"
    cp "$d/hosts/$1" "$run/$1/.ssh/known_hosts"
    while [ ! -e $run/stop ]; do
        if way_out 2>/dev/null; then
            # what the last try said, per master ($run is the system's /run later: the place to look why)
            HOME="$run/$1" dbclient -i $d/key -N -K 15 -o ExitOnForwardFailure=yes -p "$3" -R "$4:$5:127.0.0.1:$6" \
                "kiwi-relay@$2" < /dev/null > "$run/$1.log" 2>&1 &
            echo $! > "$run/$1.pid"
            wait $!
        fi
        sleep @RETRY@
    done
}
while read -r m a p l lp bp; do
    [ -n "$bp" ] || continue
    dial "$m" "$a" "$p" "$l" "$lp" "$bp" &
    echo $! >> $run/loops
done < $d/targets
exit 0
'''.replace("@RETRY@", str(RETRY))
DEBIAN_BOTTOM = r'''#!/bin/sh
# kiwi-server: the unlock tunnel ends before the system starts (backlog 209, 18 Dec 2026)
[ "$1" = prereqs ] && exit 0
run=/run/kiwi-relay
[ -d $run ] || exit 0
: > $run/stop
for f in $run/loops $run/*.pid; do
    [ -f "$f" ] || continue
    for p in $(cat "$f"); do kill "$p" 2>/dev/null; done
done
exit 0
'''
# the boot system holds a private key now: its image unreadable for the machine's users (initramfs.conf(5))
DEBIAN_CONF = "UMASK=0077\n"
# UMASK covers initramfs-tools' own image; Armbian's post-update hook (99-uboot) and flash-kernel make a u-boot copy
# (uInitrd) with the default mode: after every rebuild, by whatever made it, all of them for root only. run-parts takes
# them by name: zz-kiwi-relay after 99-uboot and zz-flash-kernel. A boot partition on FAT (/boot/firmware) has no modes.
DEBIAN_POST_UPDATE = r'''#!/bin/sh
# kiwi-server: Boot SSH's host key is in the boot system: its images for root only (backlog 209, 18 Dec 2026)
for f in /boot/initrd.img-* /boot/uInitrd-* /boot/uInitrd /boot/initrd.img; do
    if [ -e "$f" ]; then chmod 0600 "$f"; fi
done
exit 0
'''
POST_UPDATE_PATH = "/etc/initramfs/post-update.d/zz-kiwi-relay"

# Even without a tunnel, Dropbear has its own private host key. Before the first boot and before apt can rebuild an image.
DEBIAN_PRIVATE = r'''
it=/etc/initramfs-tools
pu=@POST_UPDATE_PATH@
relay_put() {       # PATH MODE: stdin becomes PATH, unless it is that already
    cat > "$1.new"
    if cmp -s "$1.new" "$1" && [ "$(stat -c %a "$1")" = "${2#0}" ]; then rm -f "$1.new"; else chmod "$2" "$1.new"; mv -f "$1.new" "$1"; changed=1; fi
}
mkdir -p $it/conf.d "$(dirname $pu)"
relay_put $it/conf.d/kiwi-relay 0644 <<'KIWI_EOF'
@CONF@KIWI_EOF
relay_put $pu 0755 <<'KIWI_EOF'
@POST_UPDATE@KIWI_EOF
sh $pu          # (the images there now: a rebuild below runs it again)
'''.replace("@CONF@", DEBIAN_CONF).replace("@POST_UPDATE_PATH@", POST_UPDATE_PATH).replace("@POST_UPDATE@", DEBIAN_POST_UPDATE)

# A part of unlock.PREPARE_DROPBEAR (`changed` when a file changed), which makes every kernel's boot system after it where one
# lacks what is set (unlock.BOOT_IMAGES). stdout: "relay KEY".
DEBIAN_PART = r'''
# the unlock tunnel (backlog 209, 18 Dec 2026): this boot system dials the masters and offers its SSH there
r=@ON_MACHINE@
relay_key='@KEY@' relay_on='@ON@'
if [ -n "$relay_key" ]; then
    mkdir -p $r; chmod 0700 $r
    if [ ! -s $r/key ]; then dropbearkey -t ed25519 -f $r/key >/dev/null 2>&1; changed=1; fi
    echo "relay $(dropbearkey -y -f $r/key | grep '^ssh-ed25519' | cut -d' ' -f1,2)"
fi
if [ -n "$relay_on" ]; then
    relay_put "${r:?}/targets" 0600 <<'KIWI_EOF'
@TARGETS@KIWI_EOF
@HOSTS@    rm -f "${r:?}/known_hosts"
    relay_put $it/hooks/kiwi-relay 0755 <<'KIWI_EOF'
@HOOK@KIWI_EOF
    relay_put $it/scripts/init-premount/kiwi-relay 0755 <<'KIWI_EOF'
@PREMOUNT@KIWI_EOF
    relay_put $it/scripts/init-bottom/kiwi-relay 0755 <<'KIWI_EOF'
@BOTTOM@KIWI_EOF
else
    for f in $it/hooks/kiwi-relay $it/scripts/init-premount/kiwi-relay $it/scripts/init-bottom/kiwi-relay; do
        if [ -e $f ]; then rm -f $f; changed=1; fi
    done
    rm -f "${r:?}/targets" "${r:?}/known_hosts" "${r:?}"/hosts/*
fi
'''


def debian_part(host, targets):
    """The tunnel's part of Debian's boot system set-up: its key (made there, once), the masters it dials (each with its
    own known_hosts) and the initramfs-tools scripts; without a master to dial they go. Nothing secret in it: the key
    never leaves the machine."""
    from ...bootrelay import ON_MACHINE, _hosts_part, _targets_text, participants
    on = bool(targets)
    return (DEBIAN_PART.replace("@ON_MACHINE@", ON_MACHINE).replace("@KEY@", "1" if host.name in participants(host.fleet) else "")
            .replace("@ON@", "1" if on else "").replace("@TARGETS@", _targets_text(targets))
            .replace("@HOSTS@", _hosts_part(host, targets) if on else "")
            .replace("@HOOK@", DEBIAN_HOOK).replace("@PREMOUNT@", DEBIAN_PREMOUNT).replace("@BOTTOM@", DEBIAN_BOTTOM))
