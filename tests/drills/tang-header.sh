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

# The same two Tang servers through two routes each, with their emergency keys.
# The large header must fit a second copy while the first is still working.
dual=$(PYTHONPATH=/src/lib python3 - "$(adv 1)" "$(adv 2)" <<'PY'
import json
import sys
from kiwiserver import unlock

pins = [{"url": "http://127.0.0.1:750%d" % n, "also": ["http://localhost:750%d" % n], "adv": adv}
        for n, adv in enumerate(sys.argv[1:], 1)]
print(json.dumps(unlock.tree_of(pins, 2, pins), separators=(",", ":")))
PY
) || exit 1
opts=$(PYTHONPATH=/src/lib python3 -c 'from kiwiserver import luks; print(luks.FORMAT_OPTIONS)')
truncate -s 40M large
cryptsetup luksFormat -q --type luks2 $opts --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file pw large || exit 1
bind large "$dual" "" "" ""
[ "$rc" = 0 ] && opens large; ok $? "both routes and emergency keys fit on a new disk ($rc)"
bind large "$dual" "$(old large)" prove ""
[ "$rc" = 0 ] && [ "$(old large | wc -w)" = 1 ] && opens large; ok $? "both routes can be renewed without losing the old slot first ($rc)"

disk full 0; n=11
while printf '{"type":"fill","keyslots":[],"x":"%s"}' "$(head -c 750 /dev/zero | tr '\0' x)" | cryptsetup token import --token-id "$n" full 2>/dev/null; do n=$((n + 1)); done
bind full "$(one 2)" "$(old full)" prove keep
[ "$rc" = 4 ] && [ "$(by full)" = "7501 " ] && opens full; ok $? "full, the binding it has is good enough: it stays ($rc)"
bind full "$(one 2)" "$(old full)" prove ""
[ "$rc" = 0 ] && [ "$(by full)" = "7502 " ] && opens full; ok $? "full: old and new change places ($rc, $(by full))"
disk twin 0; clevis luks bind -y -k pw -d twin sss "$(one 1)"; n=11      # (two old ones: a renewal was cut off between new and old)
while printf '{"type":"fill","keyslots":[],"x":"%s"}' "$(head -c 750 /dev/zero | tr '\0' x)" | cryptsetup token import --token-id "$n" twin 2>/dev/null; do n=$((n + 1)); done
bind twin "$(one 2)" "$(old twin | sed 's/ $//')" prove ""
[ "$rc" = 0 ] && [ "$(by twin)" = "7502 " ] && [ "$(old twin | wc -w)" = 1 ] && [ "$(cryptsetup luksDump twin | grep -c ': clevis')" = 1 ] && opens twin; ok $? "full with two old ones: the new one takes their place ($rc, $(by twin))"
two=$(printf '{"t":1,"pins":{"tang":[%s,%s]}}' "$(tang 2)" "$(tang 3)")
disk pair 0; clevis luks bind -y -k pw -d pair sss "$(one 1)"; n=11       # (the larger new one needs the room of both old ones)
while printf '{"type":"fill","keyslots":[],"x":"%s"}' "$(head -c 750 /dev/zero | tr '\0' x)" | cryptsetup token import --token-id "$n" pair 2>/dev/null; do n=$((n + 1)); done
bind pair "$two" "$(old pair | sed 's/ $//')" prove ""
[ "$rc" = 0 ] && [ "$(by pair)" = "7502 7503 " ] && [ "$(old pair | wc -w)" = 1 ] && opens pair; ok $? "two old ones make room for one larger new one ($rc, $(by pair): $(tail -n 1 out | cut -c1-90))"
# (not one byte more: the new key slot fits only when the old token is gone)
disk brim 0; for x in 750 200 60 20; do n=0; while [ "$n" -lt 32 ]; do printf '{"type":"fill","keyslots":[],"x":"%s"}' "$(head -c "$x" /dev/zero | tr '\0' x)" | cryptsetup token import --token-id "$n" brim 2>/dev/null; n=$((n + 1)); done; done
bind brim "$(one 2)" "$(old brim | sed 's/ $//')" prove ""
[ "$rc" = 0 ] && [ "$(by brim)" = "7502 " ] && [ "$(old brim | wc -w)" = 1 ] && opens brim; ok $? "full to the brim: the old token makes room for the new one ($rc, $(by brim): $(tail -n 1 out | cut -c1-90))"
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
[ "$rc" = 3 ] && [ "$(by roomy)" = "7502 " ] && opens roomy; ok $? "without a proof request, the old binding still stays ($rc)"
kill "${pids[@]}" 2>/dev/null
ls /run/kiwi-luks.* >/dev/null 2>&1; [ $? != 0 ]; ok $? "nothing is left in /run"
if [ "$fails" = 0 ]; then echo "tang-header: all passed"; else echo "tang-header: $fails FAILED"; exit 1; fi
