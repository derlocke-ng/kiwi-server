#!/usr/bin/env bash
# Netboot where Pi-hole is the LAN's DHCP server (docs/design/local-first.md, 2): Pi-hole's own dnsmasq answers
# the network boot of the machines that wait, the netboot app runs TFTP, HTTP and HTTPS only. Beside
# netboot-vm.sh's lab, on a network of its own without any other DHCP server:
#
#   kpxe-ph       libvirt network 10.82.0.0/24, NAT, no DHCP of libvirt's: Pi-hole hands out the addresses
#   kpxe-phnode   Debian 13 at 10.82.0.10: Pi-hole (docker.io/pihole/pihole, its DHCP on, the dns app's lines as
#                 kiwi-modules renders them for a machine with dns + dhcp-relay + netboot; on the host's network
#                 here, where a node has the dhcp-relay app carry the requests to it) and the netboot app
#                 (Pi-hole mode, its quadlet from kiwi-modules); the netboot node's files and image copied from
#                 kpxe-node, not downloaded again
#
#   netboot-pihole.sh up CHAIN KEY [VMHOST]   the network, the node, Pi-hole and the netboot app (CHAIN, KEY: its
#                                             certificate for 10.82.0.10 from the lab network's CA)
#   netboot-pihole.sh put MAC TAR [VMHOST]    a machine's installer onto it
#   netboot-pihole.sh boot NAME uefi|uefi-sb|bios MAC [VMHOST]   an empty VM on kpxe-ph that starts from the network
#   netboot-pihole.sh node COMMAND [VMHOST]   a command as root on it
#   netboot-pihole.sh down [VMHOST]           its VMs and its network gone (kpxe-node stays)
set -u
cmd=${1:?up, put, boot, node or down}
D=/mnt/nvme_2tb/share/virt/kpxe
L=${KPXE_DIR:-/run/user/1000/kpxe}
NODE=10.82.0.10
MODS=${KIWI_MODULES:-$(cd "$(dirname "$0")/../../../kiwi-modules" 2>/dev/null && pwd)}
here=$(cd "$(dirname "$0")" && pwd)
V="virsh -c qemu:///system"
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
case $cmd in up|put) VMHOST=${4:-sh3} ;; boot) VMHOST=${5:-sh3} ;; node) VMHOST=${3:-sh3} ;; *) VMHOST=${2:-sh3} ;; esac
on() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$VMHOST" "$@"; }
to() {
    local who=$1; shift
    ssh -o BatchMode=yes -o ConnectTimeout=15 -o ProxyJump="$VMHOST" -o IdentitiesOnly=yes -i "$L/lab_ed25519" \
        -o UserKnownHostsFile="$L/known_hosts" -o StrictHostKeyChecking=accept-new "$who" "$@"
}
case $cmd in
node) to "root@$NODE" "${2:?a command}"; exit $? ;;
put) to "root@$NODE" "podman exec -i kn-netboot python3 /usr/local/bin/netboot.py put ${2:?its MAC}" < "${3:?the tar}"; exit $? ;;
boot)
    # the same VM as netboot-vm.sh makes, on this network
    sed -e 's/network=kpxe,/network=kpxe-ph,/' "$here/netboot-vm.sh" > "$L/netboot-vm-ph.sh"
    bash "$L/netboot-vm-ph.sh" boot "$2" "$3" "$4" "$VMHOST"; rc=$?; rm -f "$L/netboot-vm-ph.sh"; exit $rc ;;
down)
    on "for d in kpxe-phnode \$($V list --all --name | grep '^kpxe-ph'); do $V destroy \$d; $V undefine \$d --remove-all-storage --nvram || $V undefine \$d --remove-all-storage; done
        $V net-destroy kpxe-ph; $V net-undefine kpxe-ph; rm -rf $D/seed-phnode $D/seed-phnode.iso" >/dev/null 2>&1
    say "kpxe-ph is gone"; exit 0 ;;
up) ;;
*) echo "up, put, boot, node or down" >&2; exit 2 ;;
esac
chain=${2:?its certificate chain}; key=${3:?its key}
if ! on "$V net-info kpxe-ph" >/dev/null 2>&1; then
    on "cat > $D/net-ph.xml <<'XML'
<network><name>kpxe-ph</name><forward mode='nat'/><bridge name='virbr-kpxeph' stp='on' delay='0'/>
<ip address='10.82.0.1' netmask='255.255.255.0'/></network>
XML
$V net-define $D/net-ph.xml >/dev/null && $V net-start kpxe-ph >/dev/null" || { say "FAIL the network kpxe-ph"; exit 1; }
fi
say "network kpxe-ph: 10.82.0.0/24, no DHCP but Pi-hole's"
pub=$(cat "$L/lab_ed25519.pub")
if ! on "$V dominfo kpxe-phnode" >/dev/null 2>&1; then
    on "set -e; cd $D; cp debian-13.qcow2 phnode.qcow2 && qemu-img resize phnode.qcow2 20G >/dev/null
        rm -rf seed-phnode && mkdir seed-phnode && cd seed-phnode
        printf 'instance-id: kpxe-phnode\nlocal-hostname: kpxe-phnode\n' > meta-data
        cat > user-data <<UD
#cloud-config
disable_root: false
ssh_authorized_keys: ['$pub']
package_update: true
packages: [podman]
UD
        cat > network-config <<NC
version: 2
ethernets:
  lan0:
    match: {name: \"e*\"}
    addresses: [$NODE/24]
    routes: [{to: default, via: 10.82.0.1}]
    nameservers: {addresses: [10.82.0.1]}
NC
        xorriso -as mkisofs -quiet -output ../seed-phnode.iso -volid cidata -joliet -rock user-data meta-data network-config
        cd .. && virt-install --connect qemu:///system --name kpxe-phnode --memory 2048 --vcpus 2 --cpu host-passthrough --boot uefi --import \
            --disk path=$D/phnode.qcow2,bus=virtio --disk path=$D/seed-phnode.iso,device=cdrom --osinfo linux2022 \
            --graphics none --noautoconsole --network network=kpxe-ph,model=virtio >/dev/null" || { say "FAIL the node VM"; exit 1; }
fi
n=60
until to "root@$NODE" "command -v podman >/dev/null && cloud-init status 2>/dev/null | grep -q done" 2>/dev/null; do
    n=$((n - 1)); [ "$n" -gt 0 ] || { say "FAIL the node does not answer at $NODE"; exit 1; }; sleep 10
done
say "PASS the node answers at $NODE"
# the netboot image and the installers' files from kpxe-node: nothing downloaded twice
to root@10.81.0.10 "podman save ghcr.io/derlocke-ng/netboot:1-kiwi1" | to "root@$NODE" "podman load -q" | tail -n 1
to root@10.81.0.10 "tar -C /srv/kiwi/kn-netboot -cf - files" | to "root@$NODE" "mkdir -p /srv/kiwi/kn-netboot/dhcp /srv/kiwi/kn-netboot/tls && tar -C /srv/kiwi/kn-netboot -xf -"
{ cat "$chain"; printf '\n--KEY--\n'; cat "$key"; } | to "root@$NODE" "umask 077; cd /srv/kiwi/kn-netboot/tls && awk '/^--KEY--\$/{k=1; next} { if (k) print > \"privkey.pem\"; else print > \"fullchain.pem\" }' && chmod 0644 fullchain.pem"
# the apps as kiwi-modules renders them for a machine with Pi-hole's DHCP on
R=$(mktemp -d "$L/render.XXXX")
head -c 32 /dev/urandom > "$R/seed"
cat > "$R/node.yaml" <<EOF
name: phnode
domain: kpxe
target: debian
role: node
seed: seed
node:
  docker_dir: /srv/kiwi
  modules: [dns, dhcp-relay, netboot]
  dns: {dhcp_enabled: true, dhcp_start: 10.82.0.100, dhcp_end: 10.82.0.199, dhcp_router: 10.82.0.1, upstream_dns: 10.82.0.1}
  netboot: {address: $NODE/24}
EOF
"$MODS/bin/kiwi-modules" render "$R/node.yaml" -o "$R/out" >/dev/null || { rm -rf "$R"; say "FAIL rendering"; exit 1; }
lines=$(python3 -c 'import sys, yaml; e = yaml.safe_load(open(sys.argv[1]))["services"]["kn-pihole"]["environment"]
print(next(x for x in e if x.startswith("FTLCONF_misc_dnsmasq_lines=")).split("=", 1)[1])' "$R/out/docker-compose.yml")
to "root@$NODE" "cat > /etc/containers/systemd/kn-netboot.container && systemctl daemon-reload && systemctl restart kn-netboot.service" \
    < "$R/out/quadlets/kn-netboot.container" || { rm -rf "$R"; say "FAIL the netboot app"; exit 1; }
rm -rf "$R"
printf '%s\n' "$lines" | to "root@$NODE" "lines=\$(cat); podman rm -f kn-pihole >/dev/null 2>&1; podman run -d --name kn-pihole --network host \
    --cap-add NET_ADMIN --cap-add NET_RAW --cap-add NET_BIND_SERVICE -e TZ=UTC -e FTLCONF_dns_port=5353 \
    -e FTLCONF_dhcp_active=true -e FTLCONF_dhcp_start=10.82.0.100 -e FTLCONF_dhcp_end=10.82.0.199 -e FTLCONF_dhcp_router=10.82.0.1 \
    -e \"FTLCONF_misc_dnsmasq_lines=\$lines\" -e FTLCONF_webserver_port=8081 \
    -v /srv/kiwi/kn-netboot/dhcp:/etc/kiwi-netboot:ro,z docker.io/pihole/pihole:latest >/dev/null" || { say "FAIL Pi-hole"; exit 1; }
sleep 15
to "root@$NODE" "podman logs kn-netboot 2>&1 | grep 'HTTP at' | tail -n 1; podman exec kn-pihole sh -c 'grep -c kiwi /etc/pihole/dnsmasq.conf; grep -E \"dhcp-hostsdir|dhcp-boot\" /etc/pihole/dnsmasq.conf'"
say "PASS Pi-hole and the netboot app run on $NODE"
