#!/usr/bin/env python3
"""Whole starts of an encrypted laptop at home, away from home by cable, away by a phone's USB tethering, and without a network
(docs/design/unlock.md, "Away from home"; lib/kiwiserver/awayboot.py). The laptop has the LUKS slots and the boot system that Kiwi Agent's own functions
make. The other side is one VM: the LAN at home with its Tang server, a hotel's LAN, a phone, and the public address of a master with the public part
of the Tang server behind it, with the real Tang image and the key script of kiwi-server.

    away-boot.py [--host lemlab] [--modules KIWI-MODULES] up            the networks, that VM, the images
    away-boot.py [--host lemlab] build debian|fedora [base] [home] [away] [image]   the laptop's disk: with the slot for home alone, as Clevis has it (base) and
                                                                        with Kiwi Agent's part of the boot system (home), and with both slots (away). image (Fedora):
                                                                        both slots and the boot system of an image as Bluefin's
    away-boot.py [--host lemlab] run debian|fedora [CASE ...] [--runs 3]
    away-boot.py [--host lemlab] down                                   everything of lk461 gone, the images too

Needs a VM host that `ssh HOST` reaches as root, with libvirt, socat, xorriso and 15 GB; there ../kiwi-lab/debian-13.qcow2 (Debian's image for clouds: the laptop
gets the normal kernel as a package, for its cards) and ../kiwi-lab/fedora-45.qcow2, and here the module's Tang image in podman's store. The phone is QEMU's usb-net card (driver cdc_ether)."""
import argparse
import json
import os
import re
import select
import subprocess
import sys
import tempfile
import time

HERE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
D = "/mnt/nvme_2tb/share/virt/lk461"
PORT = 7675
NETS = {"lk461-nat": "<forward mode='nat'/><bridge name='lk461n' stp='off' delay='0'/><ip address='192.168.146.1' netmask='255.255.255.0'>"
                     "<dhcp><range start='192.168.146.10' end='192.168.146.90'/></dhcp></ip>",
        "lk461-cable": "<bridge name='lk461c' stp='off' delay='0'/>", "lk461-usb": "<bridge name='lk461u' stp='off' delay='0'/>"}
IMAGES = {"debian": os.path.dirname(D) + "/kiwi-lab/debian-13.qcow2", "fedora": os.path.dirname(D) + "/kiwi-lab/fedora-45.qcow2"}

WORLD = r'''#!/bin/bash
# world knocks: the connections to the public port so far. world internet on|off|nomaster (the master's packets are dropped, names are answered). world cable home|home6|hotel|none|off (none: a cable in, and no DHCP), world phone on|off, world home|public on|off, world t home|public ARGS (the key script), world asked home|public
C=$(ip -br link | awk '$3 == "52:54:00:46:1c:01" {print $1}'); U=$(ip -br link | awk '$3 == "52:54:00:46:1c:02" {print $1}')
serve() { # NAME CARD ADDRESS
    pkill -f "[d]nsmasq.*$1.pid"; sleep .2
    dnsmasq -x "/run/$1.pid" -i "$2" --bind-dynamic --except-interface=lo -h -R -F "${3%.*}.100,${3%.*}.150,1h" -O "3,$3" -O "6,$3" --address=/vpn.example.org/203.0.113.1 \
        ${4:+--enable-ra -F "$4,ra-only" --ra-param="$2,high,10" --dhcp-reply-delay=10} --log-dhcp --log-facility="/root/$1.log" -l "/run/$1.leases"
}
# (this VM is the LAN at home and the phone in one: by the phone no packet may reach the LAN at home, else its Tang server opens the disk and the
# case shows nothing)
nft 'table inet away; flush table inet away; table inet away { chain pre { type filter hook prerouting priority -300; }; }'
nft add rule inet away pre iifname "$U" ip daddr 192.168.50.0/24 counter drop
# (connections to the public port, counted before anything answers them: the public part's log has only the questions for a key it knows)
nft list table inet knocks >/dev/null 2>&1 || { nft 'table inet knocks { chain pre { type filter hook prerouting priority -310; }; }'
    nft add rule inet knocks pre iifname "{ $C, $U }" ip daddr 203.0.113.1 'tcp flags & (syn | ack) == syn' counter; }
case "$1 $2" in
"internet "*) nft 'table inet outside; flush table inet outside; table inet outside { chain pre { type filter hook prerouting priority -300; }; }'
    [ "$2" = on ] || nft add rule inet outside pre iifname "{ $C, $U }" ip daddr 203.0.113.1 counter drop
    [ "$2" != off ] || nft add rule inet outside pre iifname "{ $C, $U }" meta l4proto "{ tcp, udp }" th dport 53 counter drop ;;
"cable "*) pkill -f "[d]nsmasq.*cable.pid"; ip addr flush dev "$C"; ip route del blackhole 192.168.50.0/24 2>/dev/null; ip link set "$C" up
    case $2 in home) ip addr add 192.168.50.1/24 dev "$C"; ip addr add 192.168.50.30/24 dev "$C"; serve cable "$C" 192.168.50.1 ;;
    home6) ip addr add 192.168.50.1/24 dev "$C"; ip addr add 192.168.50.30/24 dev "$C"; ip addr add 2001:db8:50::1/64 dev "$C" nodad; serve cable "$C" 192.168.50.1 2001:db8:50:: ;;     # (IPv6 at once, IPv4 after 10 s)
    hotel) ip addr add 10.20.30.1/24 dev "$C"; ip route add blackhole 192.168.50.0/24; serve cable "$C" 10.20.30.1 ;; esac ;;
"phone on") ip addr flush dev "$U"; ip link set "$U" up; ip addr add 10.77.5.143/24 dev "$U"; serve phone "$U" 10.77.5.143 ;;
"phone off") pkill -f "[d]nsmasq.*phone.pid"; ip addr flush dev "$U" ;;
"home on"|"public on") podman start "tang-$1" >/dev/null ;;
"home off"|"public off") podman stop -t 1 "tang-$1" >/dev/null ;;
"t "*) n=$2; shift 2; podman exec -i "tang-$n" sh -s -- "$@" < /root/keys.sh ;;
"knocks "*) nft list table inet knocks | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' ;;
"keep "*|"back "*) d=$(podman volume inspect -f '{{.Mountpoint}}' tang-public)      # (a laptop removed: its key is gone for good, and the next case needs it)
    if [ "$1" = keep ]; then rm -rf /root/kept; cp -a "$d" /root/kept
    elif [ -d /root/kept ]; then podman stop -t 1 tang-public >/dev/null; find "$d" -mindepth 1 -delete; cp -a /root/kept/. "$d/"; rm -rf /root/kept; podman start tang-public >/dev/null; sleep 2; fi ;;
"asked "*) podman logs "tang-$2" 2>&1 | grep -c 'POST /rec/' ;;
esac
exit 0
'''

WORLD_SETUP = r'''set -e
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait >/dev/null 2>&1 || true
apt-get -q update >/dev/null; apt-get -q -y --no-install-recommends install podman netavark aardvark-dns nftables dnsmasq-base curl >/dev/null; apt-get clean
printf 'net.ipv4.ip_nonlocal_bind=1\nnet.ipv4.ip_forward=1\n' > /etc/sysctl.d/90-world.conf; sysctl -q --system
printf '[Unit]\nAfter=network.target\n[Service]\nType=oneshot\nExecStart=/sbin/ip addr replace 203.0.113.1/32 dev lo\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/public-ip.service
systemctl enable -q --now public-ip.service
podman load -q < /root/tang.tar; rm /root/tang.tar
i=$(podman images -q | head -n 1); podman rm -f tang-home tang-public >/dev/null 2>&1 || true
podman run -d --name tang-home -p 192.168.50.30:7500:7500 -v tang-home:/db "$i" >/dev/null
podman run -d --name tang-public -p 203.0.113.1:%d:7500 -v tang-public:/db -v /root/public.sh:/public.sh:ro --entrypoint /bin/sh "$i" /public.sh >/dev/null
sleep 3
''' % PORT

# In the build VM: its own system copied onto the laptop's LUKS disk, then Kiwi Agent's functions in there
BUILD = {"debian": r'''export DEBIAN_FRONTEND=noninteractive
command -v clevis >/dev/null || { apt-get -q update >/dev/null; apt-get -q -y install linux-image-amd64 cryptsetup-initramfs clevis clevis-luks clevis-initramfs rsync busybox jq >/dev/null; apt-get clean; }
''', "fedora": r'''command -v clevis >/dev/null || { dnf -q -y --setopt=install_weak_deps=False install clevis clevis-luks clevis-dracut cryptsetup rsync dracut-network jq NetworkManager procps-ng >/dev/null 2>&1
dnf -q clean all >/dev/null; }
K=$(uname -r); rpm -q "kernel-modules-$K" >/dev/null 2>&1 || dnf -q -y --setopt=install_weak_deps=False install "kernel-modules-$K" >/dev/null 2>&1 || true
'''}
BASE = r'''set -eu
cloud-init status --wait >/dev/null 2>&1 || true
@INSTALL@
L=/dev/disk/by-id/virtio-lk461lap; K=$(ls /lib/modules | grep -v cloud | sort -V | tail -n 1)
if [ "$1" = base ]; then
    cryptsetup luksFormat -q --type luks2 --key-file /root/pw $L; cryptsetup open --key-file /root/pw $L lap; mkfs.ext4 -q /dev/mapper/lap
    mkdir -p /mnt/r; mount /dev/mapper/lap /mnt/r
    rsync -aHAXx --exclude='/mnt/r/*' --exclude='/var/cache/*' --exclude='/usr/share/doc/*' --exclude='/usr/share/man/*' --exclude='/usr/share/locale/*' --exclude='/root/*.adv' / /mnt/r/
    for d in boot home var; do ! mountpoint -q /$d || rsync -aHAXx --exclude=/cache/ /$d/ /mnt/r/$d/; done       # (subvolumes of their own on Fedora)
    u=$(cryptsetup luksUUID $L); echo "lap UUID=$u none luks,discard" > /mnt/r/etc/crypttab; mkdir -p /mnt/r/var/cache; echo "/dev/mapper/lap / ext4 defaults 0 1" > /mnt/r/etc/fstab
    touch /mnt/r/etc/cloud/cloud-init.disabled; [ ! -e /mnt/r/etc/selinux/config ] || sed -i 's/^SELINUX=.*/SELINUX=permissive/' /mnt/r/etc/selinux/config
    printf '[Unit]\nAfter=multi-user.target\n[Service]\nType=oneshot\nExecStart=/bin/sh -c "{ cat /run/kiwi-away/*.log; journalctl -b -o short-monotonic --no-pager -u kiwi-away.service -u clevis-luks-askpass.service; echo LK461-UP; } > /dev/ttyS0 2>&1"\n[Install]\nWantedBy=multi-user.target\n' \
        > /mnt/r/etc/systemd/system/lk461-up.service
    ln -sf ../lk461-up.service /mnt/r/etc/systemd/system/multi-user.target.wants/lk461-up.service
    rm -f /mnt/r/etc/systemd/system/*.wants/*wait-online*
else cryptsetup open --key-file /root/pw $L lap; mkdir -p /mnt/r; mount /dev/mapper/lap /mnt/r; fi
for m in dev proc sys run; do mount --rbind /$m /mnt/r/$m; mount --make-rslave /mnt/r/$m; done
cp /root/pw /root/agent.sh /root/home.json /root/away.json /mnt/r/root/
in_there() { chroot /mnt/r bash -c ". /root/agent.sh; luks() { readlink -f $L; }; $1"; }
if [ "$1" = base ]; then
    in_there 'clevis luks bind -y -k /root/pw -d '$L' sss "$(cat /root/home.json)" && cp /root/home.json $st/unlock.json && sha256sum < $st/unlock.json | cut -d" " -f1 > $st/unlock.sum && echo 1 > $st/unlock.slot'
    if [ -e /mnt/r/usr/share/initramfs-tools/hook-functions ]; then chroot /mnt/r update-initramfs -u -k "$K" > /root/image.log 2>&1 || { tail -n 20 /root/image.log; exit 1; }
    else chroot /mnt/r dracut -f --no-hostonly --kver "$K" "/boot/initramfs-$K.img" > /root/image.log 2>&1 || { tail -n 20 /root/image.log; exit 1; }; echo 'hostonly="no"' > /mnt/r/etc/dracut.conf.d/lk461.conf; fi
elif [ "$1" = home ]; then
    in_there 'away_boot on; cat /root/said; cat $st/boot.sum'
elif [ "$1" = image ]; then     # (as phoenix-desktop makes its boot system: the same dracut lines, without ostree's module; both slots, nothing of Kiwi Agent in it)
    printf 'add_dracutmodules+=" clevis clevis-pin-tang clevis-pin-sss "\nomit_dracutmodules+=" nfs cifs nvmf "\n' > /mnt/r/etc/dracut.conf.d/90-image.conf
    in_there 'cp /root/pw $st/disk.key; echo none > $st/boot.sum; away "$(cat /root/away.json)"; rm $st/disk.key $st/boot.sum; cat /root/said; cat $st/away.slot'        # (the agent gives it none any more)
    chroot /mnt/r dracut -f --no-hostonly --reproducible --kver "$K" "/boot/initramfs-$K.img" > /root/image.log 2>&1 || { tail -n 20 /root/image.log; exit 1; }
else
    in_there 'cp /root/pw $st/disk.key; away_boot on; away "$(cat /root/away.json)"; rm $st/disk.key; cat /root/said; cat $st/away.slot $st/boot.sum'
fi
in_there "clevis luks list -d $L"
i=/mnt/r/boot/initrd.img-$K; [ -e "$i" ] || i=/mnt/r/boot/initramfs-$K.img; v=/mnt/r/boot/vmlinuz-$K; [ -e "$v" ] || v=/usr/lib/modules/$K/vmlinuz
cp "$i" "/root/initrd-$1"; cp "$v" /root/vmlinuz; chmod 644 /root/vmlinuz "/root/initrd-$1"; cryptsetup luksUUID $L > /root/uuid
rm -f /mnt/r/root/pw; umount -R /mnt/r/dev /mnt/r/proc /mnt/r/sys /mnt/r/run; umount /mnt/r; sync; cryptsetup close lap 2>/dev/null || cryptsetup close --deferred lap; ls -l /root/initrd-$1
'''

# NAME: (disk, cable, phone, home's Tang, public Tang, who may ask there: auto|open:SECONDS|removed, home:SECONDS (home's key opened then, the public one never), the password typed after SECONDS or None, what it shows)
CASES = {
    "nonet-base": ("base", "off", 0, 1, 1, "auto", 0.5, "no network, the slot for home alone: the measure"),
    "nonet": ("away", "off", 0, 1, 1, "auto", 0.5, "no network at all, both slots"),
    "cable": ("away", "hotel", 0, 1, 1, "auto", None, "away by cable: opens by itself"),
    "phone": ("away", "off", 1, 1, 1, "auto", None, "away by the phone's USB tethering: opens by itself"),
    "both": ("away", "hotel", 1, 1, 1, "auto", None, "a hotel's cable and the phone"),
    "home": ("away", "home", 0, 1, 1, "auto", None, "at home: the public port is not asked"),
    "home6": ("away", "home6", 0, 1, 1, "auto", None, "a home with IPv6 too, whose IPv4 address comes later"),
    "home6-away-demand": ("away", "home6", 0, 1, 1, "never", None, "the same, away On demand, and nobody presses anything"),
    "home6-only": ("home", "home6", 0, 1, 1, "auto", None, "a PC that never leaves such a home"),
    "home-only": ("home", "home", 0, 1, 1, "auto", None, "a PC that never leaves home: by its LAN card"),
    "home-only-base": ("base", "home", 0, 1, 1, "auto", None, "the same without Kiwi Agent's part: as it was"),
    "home-only-usb": ("home", "home-usb", 1, 1, 1, "auto", None, "the same with a USB LAN adapter that has a phone's driver, and no other cable"),
    "home-only-usb-base": ("base", "home-usb", 1, 1, 1, "auto", None, "the same without Kiwi Agent's part: as it was"),
    "home-only-demand": ("home", "home", 0, 1, 1, "home:8", None, "the same PC On demand: 8 s after the prompt Unlock disk"),
    "home-only-nonet": ("home", "off", 0, 1, 1, "auto", 0.5, "the same PC without a network"),
    "home-usb": ("away", "home-usb", 1, 1, 1, "auto", None, "a laptop at home with that adapter: the public port is not asked"),
    "home-away-demand": ("away", "home", 0, 1, 1, "never", None, "at home Automatic, away On demand, and nobody presses anything"),
    "home-phone-away-demand": ("away", "home", 1, 1, 1, "never", None, "the same with the phone in"),
    "home-away-off": ("away", "home", 0, 1, 1, "removed", None, "at home Automatic, away Off by now: its key there is gone, its slot not yet"),
    "home-no-internet": ("away", "home", 0, 1, "cut", "auto", None, "at home, the master and every name server away"),
    "docked-phone": ("away", "none", 1, 1, 1, "auto", None, "a cable in that gives no address (a dock, a NAS), away by the phone"),
    "docked-pw": ("away", "none", 0, 1, 1, "auto", 0.5, "that cable alone, the password typed at once"),
    "docked-phone-pw": ("away", "none", 1, 1, 1, "auto", 0.5, "that cable and the phone, the password typed at once"),
    "docked-base-pw": ("base", "none", 0, 1, 1, "auto", 0.5, "that cable alone, the slot for home alone: the measure"),
    "home-no-master": ("away", "home", 0, 1, "dead", "auto", None, "at home, only the master does not answer"),
    "home-no-master-demand": ("away", "home", 0, 1, "dead", "home:12", None, "the same On demand: 12 s after the prompt Unlock disk"),
    "home-no-internet-demand": ("away", "home", 0, 1, "cut", "home:12", None, "the same On demand: 12 s after the prompt Unlock disk"),
    # Bluefin, Silverblue, phoenix-desktop: the image's own boot system, without Kiwi Agent's part, with the kernel argument for the network (part `image`)
    "image-only-home": ("image-only", "home", 0, 1, 1, "auto", None, "an image system, the slot for home alone: the measure"),
    "image-only-nonet": ("image-only", "off", 0, 1, 1, "auto", 0.5, "the same without a network, the password typed at once"),
    "image-only-pw": ("image-only", "home", 0, 0, 1, "auto", 0.5, "the same at home, its Tang server off, the password typed at once"),
    "image-only-docked-pw": ("image-only", "none", 0, 1, 1, "auto", 0.5, "the same with a cable that gives no address, the password typed at once"),
    "image-home": ("image", "home", 0, 1, 1, "auto", None, "an image system with both slots at home"),
    "image-home-away-demand": ("image", "home", 0, 1, 1, "never", None, "the same, away On demand, and nobody presses anything"),
    "image-home-away-off": ("image", "home", 0, 1, 1, "removed", None, "the same, away Off by now"),
    "image-home-no-internet": ("image", "home", 0, 1, "cut", "auto", None, "the same, the master and every name server away"),
    "image-home-no-master": ("image", "home", 0, 1, "dead", "auto", None, "the same, only the master does not answer"),
    "image-home-demand": ("image", "home", 0, 1, 1, "home:8", None, "the same On demand at home"),
    "image-home-phone": ("image", "home", 1, 1, 1, "auto", None, "the same with the phone in"),
    "image-home-phone-away-demand": ("image", "home", 1, 1, 1, "never", None, "the same, away On demand, and nobody presses anything"),
    "image-cable": ("image", "hotel", 0, 1, 1, "auto", None, "an image system away by cable"),
    "image-cable-demand": ("image", "hotel", 0, 1, 1, "open:8", None, "the same On demand"),
    "image-phone": ("image", "off", 1, 1, 1, "auto", None, "the same by the phone"),
    "image-nonet": ("image", "off", 0, 1, 1, "auto", 0.5, "both slots, no network, the password typed at once"),
    "image-docked-pw": ("image", "none", 0, 1, 1, "auto", 0.5, "both slots, a cable that gives no address, the password typed at once"),
    # (an image that brings Kiwi Agent's part itself, and still has the kernel argument for the network)
    "part-home": ("part", "home", 0, 1, 1, "auto", None, "an image system with the part at home"),
    "part-home-phone-away-demand": ("part", "home", 1, 1, 1, "never", None, "the same with the phone in, away On demand, and nobody presses anything"),
    "part-home-no-master": ("part", "home", 0, 1, "dead", "auto", None, "the same, the master does not answer"),
    "part-cable": ("part", "hotel", 0, 1, 1, "auto", None, "the same away by cable"),
    "part-phone": ("part", "off", 1, 1, 1, "auto", None, "the same away by the phone"),
    "part-nonet": ("part", "off", 0, 1, 1, "auto", 0.5, "the same without a network, the password typed at once"),
    "part-docked-pw": ("part", "none", 0, 1, 1, "auto", 0.5, "the same with a cable that gives no address, the password typed at once"),
    "home-phone": ("away", "home", 1, 1, 1, "auto", None, "at home with the phone in: the same"),
    "home-demand": ("away", "home", 0, 1, 1, "home:8", None, "On demand at home: 8 s after the prompt Unlock disk opens the home's key"),
    "home-demand-base": ("base", "home", 0, 1, 1, "home:8", None, "the same, the slot for home alone: the measure"),
    "demand": ("away", "hotel", 0, 1, 1, "open:8", None, "On demand: 8 s after the prompt Unlock disk"),
    "demand-phone": ("away", "off", 1, 1, 1, "open:8", None, "On demand by the phone"),
    "public-off": ("away", "hotel", 0, 1, 0, "auto", 12, "the public Tang server is off: the password after 12 s"),
    "removed": ("away", "hotel", 0, 1, 1, "removed", 12, "the laptop was removed: the password after 12 s"),
    "hotel-base": ("base", "hotel", 0, 1, 1, "auto", 12, "a hotel's cable, the slot for home alone"),
    "phone-pw": ("away", "off", 1, 1, 0, "auto", 12, "the phone in, no Tang server there: the password after 12 s"),
}


def wrong(case, res):
    """What a start did not do as its case has it; [] when it did."""
    disk, cable, phone, _home, _public, who, typed, _what = CASES[case]
    at, asked, by, out = res["at"], res["asked"], res["by"], []
    if "prompt" not in at or "up" not in at:
        return ["it did not start"]
    os_disk = res.get("system", "").startswith("phoenix")      # (from its own disk: firmware and GRUB come first, and "root" is when the system's own services start)
    opened = at.get("root", at["up"]) if os_disk else at["up"]
    if at["prompt"] > (30 if os_disk else 5):
        out.append("the prompt came after %s s" % at["prompt"])
    if cable.startswith("home") and opened - at["prompt"] > 30:
        out.append("The laptop took more than 30 seconds to start at home after the password prompt.")
    if typed is not None:
        if "typed" not in at or by:
            out.append("it opened without the password")
        elif opened - at["typed"] > 15:
            out.append("%.1f s after the password" % (opened - at["typed"]))
    if disk not in ("away", "image", "part") or cable in ("off", "none") and not phone:
        if asked["knocks"]:
            out.append("the public port was asked without a slot or a network")
    elif not cable.startswith("home") and not asked["knocks"] and typed != 0.5:
        out.append("the public port was never asked: the case shows nothing")
    if who[:5] in ("open:", "home:") and opened < at.get("allowed", 999):
        out.append("it opened before Unlock disk")
    if who.startswith("home:"):         # (Clevis's own loop tries every slot while nobody opens the home's: the public port is asked too)
        return out if asked["home"] else out + ["the Tang server at home was not asked"]
    if cable.startswith("home"):
        if asked["public"] or asked["knocks"] or _home and not asked["home"]:
            out.append("the public port was asked at home")
    elif asked["home"]:
        out.append("the Tang server at home was reached from away: the drill's own fault")
    elif typed is None:
        if not asked["public"] or [x for x in by if x[2] != "31"]:      # (on Fedora Clevis's own loop can be the first: no line of ours then)
            out.append("not opened by the public port")
    return out


def phoenix(xml):
    """An installed phoenix-desktop (phoenix: with Kiwi Agent's part in the image, phoenix-old: before it) starts from its own disk, by UEFI."""
    xml = re.sub(r"<kernel>.*?</cmdline>", "<loader readonly='yes' type='pflash'>/usr/share/edk2/ovmf/OVMF_CODE.fd</loader>"
                 "<nvram template='/usr/share/edk2/ovmf/OVMF_VARS.fd'>%s/run-vars.fd</nvram><boot dev='hd'/>" % D, xml, flags=re.S)
    return xml.replace("<memory unit='MiB'>2048<", "<memory unit='MiB'>3072<").replace("cache='unsafe'/><source file='%s/run.qcow2'" % D, "cache='unsafe' discard='unmap'/><source file='%s/run.qcow2'" % D)


class Lab:
    def __init__(self, host, modules):
        self.host, self.modules, self.ips = host, modules, {}

    def sh(self, cmd, data=None, check=True):
        r = subprocess.run(["ssh", self.host, cmd], input=data, capture_output=True)
        if check and r.returncode:
            sys.exit("%s: %s" % (cmd[:120], (r.stderr or r.stdout).decode(errors="replace")[-600:]))
        return r.stdout.decode(errors="replace")

    def vm(self, name, cmd, data=None, check=True, raw=False):
        """A command in a VM of the lab, by its address on the NAT network."""
        if name not in self.ips:
            os.makedirs(LOGS, exist_ok=True)
            if not os.path.exists(LOGS + "/key"):
                with os.fdopen(os.open(LOGS + "/key", os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
                    f.write(self.sh("cat %s/key" % D))
            self.ips[name] = self.sh("cat %s/%s.ip" % (D, name)).strip()
        r = subprocess.run(["ssh", "-q", "-F", "/dev/null", "-i", LOGS + "/key", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "ProxyCommand=ssh %s -W %%h:%%p" % self.host, "-o", "StrictHostKeyChecking=no",
                            "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8", "-o", "ControlMaster=auto", "-o", "ControlPath=%s/c-%%C" % LOGS, "-o", "ControlPersist=90",
                            "root@" + self.ips[name], cmd], input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL if name in self.ips and cmd == "echo in" else subprocess.PIPE)
        if check and r.returncode:
            sys.exit("%s: %s: %s" % (name, cmd[:120], (r.stderr or r.stdout).decode(errors="replace")[-600:]))
        return r.stdout if raw else r.stdout.decode(errors="replace")

    def start(self, name, image, mac, more="", mem=1024, cpus=1, size="6G"):
        """A cloud image as an overlay, root by key, on the NAT network."""
        self.sh(r"""set -e; cd %(D)s; mkdir -p seed-%(n)s; [ -s key ] || ssh-keygen -q -t ed25519 -N '' -f key
printf 'instance-id: %(n)s\nlocal-hostname: %(n)s\n' > seed-%(n)s/meta-data
printf '#cloud-config\ndisable_root: false\nssh_pwauth: false\nusers:\n  - name: root\n    ssh_authorized_keys: ["%%s"]\n' "$(cat key.pub)" > seed-%(n)s/user-data
xorriso -as mkisofs -quiet -o seed-%(n)s.iso -V cidata -J -r seed-%(n)s/user-data seed-%(n)s/meta-data 2>/dev/null
[ -e %(n)s.qcow2 ] || qemu-img create -q -f qcow2 -b %(i)s -F qcow2 %(n)s.qcow2 %(s)s
virt-install --connect qemu:///system --name lk461-%(n)s --memory %(m)d --vcpus %(c)d --cpu host-passthrough --import --transient --osinfo detect=off,require=off \
 --disk path=%(D)s/%(n)s.qcow2,cache=unsafe --disk path=%(D)s/seed-%(n)s.iso,device=cdrom --network network=lk461-nat,model=virtio,mac=%(mac)s %(more)s \
 --graphics none --video none --noautoconsole >/dev/null""" % dict(D=D, n=name, i=image, s=size, m=mem, c=cpus, mac=mac, more=more))
        for _ in range(60):
            ip = self.sh("virsh -c qemu:///system net-dhcp-leases lk461-nat | awk '$3 == \"%s\" {print $1, $2, $5}' | sort | tail -n 1 | sed 's,.* ,,; s,/.*,,' | tee %s/%s.ip" % (mac, D, name)).strip()
            self.ips.pop(name, None)
            if ip and self.vm(name, "echo in", check=False).strip() == "in":
                return
            time.sleep(3)
        sys.exit("%s does not answer" % name)

    def world(self, cmd, check=True):
        return self.vm("net", "bash /root/world " + cmd, check=check)

    def up(self):
        for n, x in NETS.items():
            self.sh("mkdir -p %s; virsh -c qemu:///system net-info %s >/dev/null 2>&1 || { cat > %s/%s.xml; virsh -q -c qemu:///system net-create %s/%s.xml; }" % (D, n, D, n, D, n),
                    ("<network><name>%s</name>%s</network>" % (n, x)).encode())
        self.start("net", IMAGES["debian"], "52:54:00:46:1c:00", "--network network=lk461-cable,model=virtio,mac=52:54:00:46:1c:01 --network network=lk461-usb,model=virtio,mac=52:54:00:46:1c:02",
                   mem=768)
        with tempfile.TemporaryDirectory() as w:
            open(w + "/seed", "w").write("bm90LWEtc2VjcmV0LWZvci1hLWRyaWxsLW9ubHkhISE=\n")
            open(w + "/m.yaml", "w").write("name: box\ndomain: home\nrole: node\nseed: seed\nnode: {modules: [tang], vpn_ip: 10.8.0.25, docker_dir: %s/out, tang: {rings: {home: \"7500\"}, "
                                          "public: {home: \"7590\"}}}\n" % w)
            subprocess.run([sys.executable, "-m", "kiwimodules", "render", "m.yaml", "-o", "out"], cwd=w, check=True, stdout=subprocess.DEVNULL,
                           env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=self.modules + "/lib", KIWI_MODULES_HOME=self.modules + "/modules"))
            self.vm("net", "cat > /root/public.sh", open(w + "/out/kiwi/tang/public.sh", "rb").read())
        image = re.search(r"default: (ghcr.io\S*tang:\S*)", open(self.modules + "/modules/tang/module.yaml").read()).group(1)
        self.vm("net", "cat > /root/tang.tar", subprocess.run(["podman", "save", image], check=True, capture_output=True).stdout)
        self.vm("net", "cat > /root/keys.sh", self.lib().tangkeys.SCRIPT.encode())
        self.vm("net", "cat > /root/world", WORLD.encode())
        print(self.vm("net", WORLD_SETUP))

    def lib(self):
        sys.path.insert(0, HERE + "/lib")
        sys.dont_write_bytecode = True
        import kiwiserver.awayboot
        import kiwiserver.clientagent
        import kiwiserver.luks
        import kiwiserver.tangkeys
        return kiwiserver

    def agent(self):
        """Kiwi Agent's functions for the disk and the boot system, with a folder of their own."""
        k = self.lib()
        c = k.clientagent
        s = c.SCRIPT % {"dir": "/root/agent", "version": c.VERSION, "cil": c.CIL}

        def cut(a, b):
            return s[s.index(a):s.index(b)]
        return ("st=/var/lib/kiwi-client; mkdir -p $st; err=/root/err; NETKEY=\nsay() { echo \"said: $*\" >> /root/said; }; disksay() { say \"$@\"; }\n" + c.RETIRE + k.luks.TANG_ROOM
                + re.search(r"^put\(\) .*\n", s, re.M).group(0)
                + cut("luks() {", 'if [ "${1:-}" = prove-disk ]') + cut("unlocked() {", "toml_list() {"))

    def build(self, system, parts):
        self.sh("for v in lap bld-debian bld-fedora; do virsh -q -c qemu:///system destroy lk461-$v 2>/dev/null; done; cd %s; rm -f %s" % (D, " ".join("%s-%s.qcow2" % (system, p) for p in parts if p != "base")))
        if "base" in parts:
            self.sh("cd %s; rm -f %s-base.qcow2; qemu-img create -q -f qcow2 %s-base.qcow2 5G" % (D, system, system))
        self.world("back now")
        adv = {n: self.world("t %s keys quince" % n).strip().splitlines()[-1].split(" ", 3)[3] for n in ("home", "public")}
        policy = {"home": '{"t":1,"pins":{"tang":[{"url":"http://192.168.50.30:7500","adv":%s}]}}' % adv["home"],
                  "away": '{"t":1,"pins":{"tang":[{"url":"http://away@vpn.example.org:%d","adv":%s}]}}' % (PORT, adv["public"])}
        for what in parts:
            if what != "base":
                self.sh("cd %s; qemu-img create -q -f qcow2 -b %s-base.qcow2 -F qcow2 %s-%s.qcow2" % (D, system, system, what))
            self.start("bld-" + system, IMAGES[system], "52:54:00:46:1c:0%d" % (3 if system == "debian" else 4),
                       "--disk path=%s/%s-%s.qcow2,cache=unsafe,bus=virtio,serial=lk461lap" % (D, system, what), mem=2048, cpus=2, size="7G")
            for n, text in (("pw", "a-drills-password"), ("agent.sh", self.agent()), ("home.json", policy["home"]), ("away.json", policy["away"]),
                            ("build", BASE.replace("@INSTALL@", BUILD[system]))):
                self.vm("bld-" + system, "cat > /root/" + n, text.encode())
            print(self.vm("bld-" + system, "bash /root/build %s 2>&1; echo \"build %s: exit $?\"" % (what, what), check=False), flush=True)
            for f in ("initrd-" + what, "vmlinuz", "uuid"):
                self.sh("mkdir -p %s/boot-%s; cat > %s/boot-%s/%s" % (D, system, D, system, f), self.vm("bld-" + system, "cat /root/" + f, raw=True))
            self.vm("bld-" + system, "poweroff", check=False)
            self.sh("for i in $(seq 40); do virsh -c qemu:///system domstate lk461-bld-%s 2>/dev/null | grep -q running || break; sleep 1; done; virsh -q -c qemu:///system destroy lk461-bld-%s 2>/dev/null; true"
                    % (system, system))

    def one(self, system, case, number, timeout=100):
        disk, cable, phone, home, public, who, typed, _what = CASES[case]
        if system.startswith("phoenix"):
            timeout, disk = 330, "base" if disk in ("home", "image-only") else disk
        boot, net = disk, ""
        if disk.startswith("image"):
            disk, boot, net, timeout = "base" if disk == "image-only" else "image", "image", " rd.neednet=1 ip=dhcp", 330
        elif disk == "part":
            disk = boot = "away"
            net, timeout = " rd.neednet=1 ip=dhcp", 330
        self.world("cable %s" % ("home" if cable in ("off", "home-usb") else cable))
        self.world("phone %s" % ("on" if phone and cable != "home-usb" else "off"))
        self.world("internet %s" % {"cut": "off", "dead": "nomaster"}.get(public, "on"))
        self.world("home %s" % ("on" if home else "off"))
        self.world("public on")
        self.world("back now")              # (after a run that was cut off)
        n = int(time.time())
        self.world("t home close quince", check=False)
        self.world("t home may %d 1 %s" % (n, "" if who.startswith("home:") else "quince"))
        self.world("t public close quince", check=False)
        self.world("t public may %d 1 %s" % (n, "quince" if who == "auto" else ""))
        if who == "removed":
            self.world("keep now")
            self.world("t public gone quince")
        if not public:
            self.world("public off")
        os_disk = system.startswith("phoenix")
        uuid = "" if os_disk else self.sh("cat %s/boot-%s/uuid" % (D, system)).strip()
        more = "" if system == "debian" else " rd.luks.uuid=%s rd.luks.name=%s=lap enforcing=0" % (uuid, uuid) + net
        usb = "<interface type='network'><mac address='52:54:00:46:1a:01'/><source network='%s'/><model type='usb-net'/></interface>" % ("lk461-cable" if cable == "home-usb" else "lk461-usb") if phone else ""
        xml = """<domain type='kvm'><name>lk461-lap</name><memory unit='MiB'>2048</memory><vcpu>2</vcpu><cpu mode='host-passthrough'/>
<os><type arch='x86_64' machine='q35'>hvm</type><kernel>%s/boot-%s/vmlinuz</kernel><initrd>%s/boot-%s/initrd-%s</initrd><cmdline>root=/dev/mapper/lap ro console=ttyS0,115200%s</cmdline></os>
<features><acpi/></features><on_reboot>destroy</on_reboot><devices><controller type='usb' model='qemu-xhci'/>
<disk type='file' device='disk'><driver name='qemu' type='qcow2' cache='unsafe'/><source file='%s/run.qcow2'/><target dev='vda' bus='virtio'/><serial>lk461lap</serial></disk>
<interface type='network'><mac address='52:54:00:46:1b:01'/><source network='lk461-cable'/><model type='e1000e'/><link state='%s'/></interface>%s
<serial type='unix'><source mode='bind' path='/run/lk461-lap.sock'/></serial><rng model='virtio'><backend model='random'>/dev/urandom</backend></rng></devices></domain>""" % (
            D, system, D, system, boot, more, D, "down" if cable in ("off", "home-usb") else "up", usb)
        before, knocks = {n: int(self.world("asked " + n) or 0) for n in ("home", "public")}, int(self.world("knocks"))
        self.sh("cd %s; virsh -q -c qemu:///system destroy lk461-lap >/dev/null 2>&1; rm -f run.qcow2 run-vars.fd; qemu-img create -q -f qcow2 -b %s-%s.qcow2 -F qcow2 run.qcow2; cat > run.xml"
                % (D, system, disk), (phoenix(xml) if os_disk else xml).encode())
        began = time.time()
        con = subprocess.Popen(["ssh", self.host, "virsh -q -c qemu:///system create %s/run.xml >/dev/null && echo LK461-GO && exec socat - UNIX-CONNECT:/run/lk461-lap.sock" % D],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        os.set_blocking(con.stdout.fileno(), False)
        text, at = b"", {}
        os.makedirs(LOGS, exist_ok=True)
        while time.time() - began < timeout and "up" not in at:
            if select.select([con.stdout], [], [], .05)[0]:
                got = con.stdout.read() or b""
                if not got and con.poll() is not None:
                    break
                text += got
            now = time.time() - began
            if "go" not in at and b"LK461-GO" in text:
                at["go"] = now
            if "prompt" not in at and re.search(rb"Please unlock disk|Please enter (passphrase|LUKS|password)|passphrase for disk", text):
                at["prompt"] = now
            if "prompt" in at and typed is not None and "typed" not in at and now - at["prompt"] >= typed:
                con.stdin.write(b"a-drills-password\n")
                con.stdin.flush()
                at["typed"] = now
            if "prompt" in at and who[:5] in ("open:", "home:") and "allowed" not in at and now - at["prompt"] >= float(who[5:]):
                self.world("t %s open 5 quince" % ("home" if who[:5] == "home:" else "public"))
                at["allowed"] = time.time() - began
            if "root" not in at and b"LK461-ROOT" in text:
                at["root"] = now
            if b"LK461-UP" in text:
                at["up"] = now
        con.kill()
        self.sh("virsh -q -c qemu:///system destroy lk461-lap 2>/dev/null; rm -f %s/run.qcow2 %s/run-vars.fd" % (D, D), check=False)
        log = re.sub(rb"\x1b\[[0-9;?]*[a-zA-Z]|\r", b"", text).decode(errors="replace")
        with open("%s/%s-%s-%d.log" % (LOGS, system, case, number), "w") as f:
            f.write(log)
        self.world("public on")
        self.world("back now")
        asked = dict({n: int(self.world("asked " + n) or 0) - before[n] for n in before}, knocks=int(self.world("knocks")) - knocks)
        at = {k: round(v - at.get("go", 0), 1) for k, v in at.items() if k != "go"}
        res = dict(system=system, case=case, run=number, at=at, asked=asked, by=re.findall(r"kiwi-away (\w+), (\d+) s: \S+ unlocked by slot (\d+)", log))
        res["wrong"] = wrong(case, res)
        print(json.dumps(res), flush=True)
        with open(LOGS + "/results.jsonl", "a") as f:
            f.write(json.dumps(res) + "\n")
        return res

    def down(self):
        self.sh("for d in $(virsh -c qemu:///system list --all --name | grep '^lk461-'); do virsh -q -c qemu:///system destroy $d; done; "
                "for n in %s; do virsh -q -c qemu:///system net-destroy $n; done; rm -rf %s" % (" ".join(NETS), D), check=False)
        print(self.sh("virsh -c qemu:///system list --all --name; virsh -c qemu:///system net-list --all --name; ls %s" % os.path.dirname(D)))


LOGS = os.path.expanduser(os.environ.get("AWAY_BOOT_LOGS", "~/kiwi-vm/away-boot"))


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--host", default="lemlab")
    a.add_argument("--modules", default=HERE)
    a.add_argument("what", choices=["up", "build", "run", "down"])
    a.add_argument("system", nargs="?", choices=["debian", "fedora", "phoenix", "phoenix-old"], help="phoenix*: NAME-base.qcow2 and NAME-away.qcow2 in the lab's folder, installed from the image")
    a.add_argument("cases", nargs="*")
    a.add_argument("--runs", type=int, default=3)
    a = a.parse_args(argv)
    lab = Lab(a.host, os.path.abspath(a.modules))
    if a.what in ("up", "down"):
        getattr(lab, a.what)()
    elif a.what == "build":
        lab.build(a.system, a.cases or ["base", "home", "away"])
    else:
        lab.vm("net", "cat > /root/world", WORLD.encode())
        cases = a.cases or [c for c, (disk, *_) in CASES.items() if not disk.startswith("image")]
        bad = [r for c in cases for r in (lab.one(a.system, c, i) for i in range(1, a.runs + 1)) if r["wrong"]]
        print("%d wrong" % len(bad))
        return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
