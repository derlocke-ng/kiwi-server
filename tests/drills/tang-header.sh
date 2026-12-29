#!/usr/bin/env bash
# The binding of a disk to its Tang servers on a real LUKS2 header (unlock.BIND_SCRIPT), with the real cryptsetup, Clevis and
# Tang: a header with room, a full one where old and new change places, a new binding that fits nowhere, and one whose Tang
# server does not answer. The "disk" is a file, so it needs no device, no root on the machine and no VM:
#   podman run --rm -v "$PWD:/src:ro" docker.io/library/debian:trixie bash /src/tests/drills/tang-header.sh
set -u
[ -e /run/.containerenv ] || [ -e /.dockerenv ] || { echo "run it in a container: it installs packages"; exit 2; }
command -v clevis >/dev/null && command -v python3 >/dev/null || {
    apt-get -q update >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get -q -y --no-install-recommends install \
        cryptsetup-bin clevis clevis-luks tang jose curl python3 python3-yaml openssl >/dev/null || exit 1; }
cd "$(mktemp -d)" || exit 1
fails=0
ok() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; fails=$((fails + 1)); fi; }
PYTHONPATH=/src/lib python3 -c 'from kiwiserver import unlock; print(unlock.BIND_SCRIPT, end="")' > bind.sh || exit 1
tangd=$(find / -xdev -name tangd -type f 2>/dev/null | head -n 1)
keygen=$(find / -xdev -name tangd-keygen -type f 2>/dev/null | head -n 1)
for n in 1 2 3; do
    mkdir "db$n"; "$keygen" "db$n"; "$tangd" -l -p "750$n" "db$n" > "tang$n.log" 2>&1 & pids[n]=$!
done
sleep 1
adv() { curl -fs "http://127.0.0.1:750$1/adv"; }
tang() { printf '{"url":"http://127.0.0.1:750%s","adv":%s}' "$1" "$(adv "$1")"; }
one() { printf '{"t":1,"pins":{"tang":[%s]}}' "$(tang "$1")"; }
disk() {    # FILE FILL: a disk with the password `pw`, bound to server 1; FILL more tokens fill its header
    truncate -s 40M "$1"; printf pw > pw
    cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file pw "$1" || exit 1
    local i; for i in $(seq 1 "$2"); do
        printf '{"type":"fill","keyslots":[],"x":"%s"}' "$(head -c 750 /dev/zero | tr '\0' x)" | cryptsetup token import --token-id "$((i + 10))" "$1" || break
    done 2>/dev/null
    clevis luks bind -y -k pw -d "$1" sss "$(one 1)" || exit 1
}
bind() { printf '%s\n%s\n%s\n%s\n%s\n%s\n' pw "$PWD/$1" "$2" "$3" "$4" "$5" | bash bind.sh > out 2>&1; rc=$?; }
old() { clevis luks list -d "$1" | sed -n 's/^\([0-9]*\): sss .*/\1/p' | tr '\n' ' '; }
opens() { local s; for s in $(old "$1"); do clevis luks pass -d "$1" -s "$s" 2>/dev/null | cryptsetup open --test-passphrase --key-slot "$s" --key-file=- "$1" && return 0; done; return 1; }
by() { clevis luks list -d "$1" | grep -o '750[0-9]' | sort -u | tr '\n' ' '; }

disk roomy 0
bind roomy "$(one 2)" "$(old roomy)" prove ""
[ "$rc" = 0 ] && [ "$(by roomy)" = "7502 " ] && opens roomy; ok $? "room for both: bound to the new server ($rc, $(by roomy))"

disk full 0; n=11
while printf '{"type":"fill","keyslots":[],"x":"%s"}' "$(head -c 750 /dev/zero | tr '\0' x)" | cryptsetup token import --token-id "$n" full 2>/dev/null; do n=$((n + 1)); done
bind full "$(one 2)" "$(old full)" prove keep
[ "$rc" = 4 ] && [ "$(by full)" = "7501 " ] && opens full; ok $? "full, the binding it has is good enough: it stays ($rc)"
bind full "$(one 2)" "$(old full)" prove ""
[ "$rc" = 0 ] && [ "$(by full)" = "7502 " ] && opens full; ok $? "full: old and new change places ($rc, $(by full))"
three=$(printf '{"t":2,"pins":{"tang":[%s,%s,%s]}}' "$(tang 1)" "$(tang 2)" "$(tang 3)")
now=$(sha256sum < full)
bind full "$three" "$(old full)" prove ""
[ "$rc" = 4 ] && [ "$now" = "$(sha256sum < full)" ] && opens full; ok $? "a binding that fits nowhere: not a byte of the disk changed ($rc: $(tail -n 1 out))"
bind full "$three" "$(old full)" prove "$(one 3)"
[ "$rc" = 0 ] && [ "$(by full)" = "7503 " ] && grep -q 'one way only' out && opens full; ok $? "the smaller tree is taken then, and it says so ($rc, $(by full))"
tree=$(one 1); kill "${pids[1]}"; wait "${pids[1]}" 2>/dev/null
now=$(sha256sum < full)
bind full "$tree" "$(old full)" prove ""
[ "$rc" = 3 ] && [ "$now" = "$(sha256sum < full)" ] && opens full; ok $? "full, the new server does not answer: not a byte of the disk changed ($rc)"
bind roomy "$tree" "$(old roomy)" prove ""
[ "$rc" = 3 ] && [ "$(by roomy)" = "7502 " ] && opens roomy; ok $? "room, the new server does not answer: the old one stays ($rc, $(by roomy))"
bind roomy "$tree" "$(old roomy)" "" ""
[ "$rc" = 0 ] && [ "$(by roomy)" = "7501 " ]; ok $? "a server that cannot be asked from here: bound without the proof ($rc, $(by roomy))"
kill "${pids[@]}" 2>/dev/null
ls /run/kiwi-luks.* >/dev/null 2>&1; [ $? != 0 ]; ok $? "nothing is left in /run"
if [ "$fails" = 0 ]; then echo "tang-header: all passed"; else echo "tang-header: $fails FAILED"; exit 1; fi
