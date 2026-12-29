#!/usr/bin/env bash
# Whole networks walked from their first start as their people walk them: a browser (Chromium) at the control page and at the accounts (the
# real Kanidm), and computers and phones that join over the page's API. One QEMU VM each (4 GB), no master, nothing rented, no real network.
#
#   tests/drills/three-networks.sh WORKDIR mixed|company [STEP...]
#   tests/drills/three-networks.sh WORKDIR stop
#
#   mixed      one admin and one password first (that is the private network, up to `restart`), then the accounts app, a second factor,
#              accounts for the admins, the recovery key, a person who joins by login alone, and the way back to one password
#   company    accounts from the first start: two admins, an operator, a viewer, somebody without a role; accounts for the admins, locks,
#              Switch user, a shared computer, a closed store, emergency logins, Disable, Offboard, the last admin, a directory (SCIM)
#   STEP...    only these, on the network a run before left standing (three-networks.py names them; one is NAME[:ARG,ARG])
#   stop       the VM of the last run ends; its disk stays for another try and goes with WORKDIR/mixed or WORKDIR/company
#
# On the VM's host, from a checkout. Before the first run, there:
#   tests/drills/starter-vm.sh WORKDIR build && tests/drills/starter-vm.sh WORKDIR install && tests/drills/starter-vm.sh WORKDIR stop
#   python3 -m venv VENV && VENV/bin/pip install playwright cryptography pyyaml jinja2 && VENV/bin/playwright install chromium-headless-shell
# and WALK_PYTHON=VENV/bin/python, with age and age-keygen on the PATH. WORKDIR's disk is not written: a network is an overlay of it (3 GB).
# Ports on the loopback: 18800 to 18804, PORT=N for five others. Pictures of every page: WORKDIR/NETWORK/shots.
# Every client has one address there, so five wrong passwords in ten minutes are everybody's: wait ten minutes before a third run of `lock`.
set -u
here=$(cd "$(dirname "$0")" && pwd)
[ $# -ge 2 ] || { sed -n '5,14p' "$0"; exit 2; }
base=$(cd "$1" && pwd) || exit 2
net=$2; shift 2
port=${PORT:-18800}
export P8740=$port P80=$((port + 1)) P8743=$((port + 2)) P443=$((port + 3)) TPM=${TPM:-1} KIWI_ON_VMHOST=1
private=(first takes lock computer:laptop phone:pixel store_closed store_closed:api forgotten restart)
mixed=("${private[@]}" app_later person:mira,admin account_login whose:laptop,mira whose:pixel,mira second_factors:mira use_accounts:mira,laptop
    no_password:laptop store_by_device:mira,pixel by_recovery:mira confirms:mira person:kim,operator,yes,mira joins:kim,kims-phone
    wrong_first:mira,desk restarts:mira,pixel back:mira after_back:mira)
company=(first:accounts takes first_admin:mira account_login person:omar,admin person:olga,operator person:vera,viewer person:noah
    second_factors:mira joins:mira,laptop,yes,pc joins:omar,omars-phone wrong_first:mira,desk use_accounts:mira,laptop no_password:laptop
    locks:mira switches:mira,omar role:olga,operator,yes role:vera,viewer role:noah,none shared_pc:omar store_by_device:mira,omars-phone
    by_recovery:mira confirms:mira restarts:omar,laptop by_recovery:omar,no confirms:omar,no account_button:mira,omar,disable
    out:omar,omars-phone account_button:mira,omar,enable offboards:mira,omar out:omar,omars-phone last_admin:mira nobody_left:mira
    directory:laptop,mira)
case $net in
stop)
    for net in mixed company; do
        [ -s "$base/$net/qemu.pid" ] && bash "$here/starter-vm.sh" "$base/$net" stop
    done
    exit 0 ;;
mixed) steps=("${mixed[@]}") ;;
company) steps=("${company[@]}") ;;
*) echo "mixed, company or stop" >&2; exit 2 ;;
esac
if [ $# -gt 0 ]; then
    steps=("$@")
else
    [ -s "$base/disk.qcow2" ] || { echo "no $base/disk.qcow2: starter-vm.sh build, install and stop first" >&2; exit 2; }
    [ -s "$base/$net/qemu.pid" ] && bash "$here/starter-vm.sh" "$base/$net" stop
    rm -rf "${base:?}/$net"
    mkdir -p "$base/$net"
    cp -r "$base/vars.fd" "$base/$net/"
    [ -d "$base/tpm" ] && cp -r "$base/tpm" "$base/$net/"
    rm -f "$base/$net/tpm/sock"
    qemu-img create -q -f qcow2 -b ../disk.qcow2 -F qcow2 "$base/$net/disk.qcow2" || exit 1
    bash "$here/starter-vm.sh" "$base/$net" start || exit 1
    sleep 20
    bash "$here/starter-vm.sh" "$base/$net" code || exit 1
fi
exec "${WALK_PYTHON:-python3}" "$here/three-networks.py" "$base/$net" "$port" "${steps[@]}"
