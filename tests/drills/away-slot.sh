#!/usr/bin/env bash
# A laptop's second LUKS slot, for away from home (Kiwi Agent's away(), docs/design/unlock.md), with the real Clevis, cryptsetup and Tang: the
# agent's own functions on LUKS files, a Tang server for home and one for the public part, both with kiwi-server's key script. No machine, no
# root, no network. One PASS or FAIL a line.
#
#   tests/drills/away-slot.sh       needs podman, the module's Tang image and localhost/kiwi-tang-client (tests/drills/tang-keys.sh makes it)
set -u
{
here=$(cd "$(dirname "$0")/../.." && pwd); w=$(mktemp -d); mkdir "$w/c"; client=localhost/kiwi-tang-client; fails=0
image=$(sed -n 's/^ *default: \(ghcr.io.*tang:.*\)/\1/p' "$here/modules/tang/module.yaml")
end() { podman rm -f -t 1 kas-home kas-public >/dev/null 2>&1; podman rm -f -t 1 kas-client >/dev/null 2>&1; podman volume rm kas-home kas-public >/dev/null 2>&1; [ "${1:-}" != all ] || rm -rf "$w"; }
trap 'end all' EXIT; end
check() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; fails=$((fails + 1)); fi; }
PYTHONDONTWRITEBYTECODE=1 python3 - "$here/lib" "$w" <<'P' || exit 2
import re, sys
sys.path.insert(0, sys.argv[1])
from kiwiserver import clientagent as c, luks, tangkeys
s = c.SCRIPT % {"dir": "/w/agent", "version": c.VERSION, "cil": c.CIL}
cut = lambda a, b: s[s.index(a):s.index(b)]
open(sys.argv[2] + "/keys.sh", "w").write(tangkeys.SCRIPT)
open(sys.argv[2] + "/c/agent.sh", "w").write(
    "st=/w/st; mkdir -p $st; err=/w/err; NETKEY=\nsay() { echo \"said: $*\" >> /w/said; }; disksay() { say \"$@\"; }\n" + c.RETIRE + luks.TANG_ROOM + re.search(r"^put\(\) .*\n", s, re.M).group(0)
    + cut("luks() {", 'if [ "${1:-}" = prove-disk ]') + cut("tang_opens() {", "toml_list() {") + "luks() { echo /w/disk; }\n")
P
podman run -d --name kas-client --network none --security-opt label=disable -v "$w/c:/w" -w /w $client sleep 900 >/dev/null || exit 2
for n in home:7501 public:7500; do
    podman run -d --name "kas-${n%:*}" --network container:kas-client --security-opt label=disable -e "TANG_PORT=${n#*:}" -v "kas-${n%:*}:/db" "$image" >/dev/null || exit 2
done; sleep 3
t() { local n=$1; shift; podman exec -i "kas-$n" sh -s -- "$@" < "$w/keys.sh"; }
c() { podman exec -i kas-client bash -c ". ./agent.sh; $1"; }
adv() { t "$1" keys "$2" | cut -d' ' -f4-; }
pin() { printf '{"url":"http://127.0.0.1:%s","adv":%s}' "$1" "$2"; }
one() { printf '{"t":1,"pins":{"tang":[%s]}}' "$1"; }
lists() { c 'clevis luks list -d disk' | sed -n 's/^\([0-9]*\): sss .*127.0.0.1:\(750[01]\).*/\1=\2/p' | tr '\n' ' '; }
opens() { c "p=\$(tang_password disk $1) && printf %s \"\$p\" | cryptsetup open --test-passphrase --key-slot $1 --key-file=- disk"; }
shuts() { ! opens "$1"; }
used() { c "cryptsetup luksDump --dump-json-metadata disk | sed 's/^ *//' | tr -d '\n' | wc -c"; }
home=$(one "$(pin 7501 "$(adv home quince)")"); away=$(one "$(pin 7500 "$(adv public quince)")")
printf %s "$home" > "$w/c/home"; printf %s "$away" > "$w/c/away"
for type in luks2 luks1; do
    echo "== $type"; top=31; [ $type = luks2 ] || top=7
    c "rm -rf disk st said; mkdir st; printf pw > pw; truncate -s 40M disk; cryptsetup luksFormat -q --type $type --pbkdf-force-iterations 1000 \$([ $type = luks1 ] || echo --pbkdf pbkdf2) --key-file pw disk
       clevis luks bind -y -k pw -d disk sss \"\$(cat home)\" && cp home st/unlock.json && sha256sum < home | cut -d' ' -f1 > st/unlock.sum && echo 1 > st/unlock.slot; echo x > st/boot.sum" 2>/dev/null || { echo "FAIL the disk was not made"; exit 1; }
    list=$((${list:-0} + 1)); t home may $list 1; c 'away "$(cat away)"'; [ "$(lists)" = "1=7501 " ]; check $? "On demand at home, nobody allowed it: no second binding yet"
    list=$((list + 1)); t home may $list 1 quince; c 'away "$(cat away)"'; [ "$(lists)" = "1=7501 $top=7500 " ]; check $? "a second binding, after the one for home ($(lists))"
    shuts $top; check $? "nothing answers for it"
    opens 1; check $? "the one for home opens"
    t public open 5 quince >/dev/null; opens $top; check $? "after Unlock disk it opens"
    t public close quince
    # a new key on both (rotate tang): the keys before answer until the disk is on the new ones
    t home new quince; t public new quince
    printf %s "$(one "$(pin 7501 "$(adv home quince)")")" > "$w/c/home2"; printf %s "$(one "$(pin 7500 "$(adv public quince)")")" > "$w/c/away2"
    c 'unlocked "$(cat home2)"; away "$(cat away2)"'; t home done quince; t public done quince
    h=$(cat "$w/c/st/unlock.slot"); a=$(cat "$w/c/st/away.slot")
    [ "$(lists)" = "$h=7501 $a=7500 " ] && [ "$h" -lt "$a" ] && opens "$h"; check $? "new keys: both slots are new, home's first ($(lists))"
    t public open 5 quince >/dev/null; opens "$a"; check $? "...and the second opens after Unlock disk"
    t public close quince
    c 'away'; [ "$(lists)" = "$h=7501 " ] && [ ! -e "$w/c/st/away.slot" ] && opens "$h"; check $? "Off: only home's is left"
    c 'cryptsetup open --test-passphrase --key-file pw disk'; check $? "the LUKS password opens all the while"
    printf %s "$(one "$(pin 7501 "$(adv home quince)")")" > "$w/c/home"; printf %s "$(one "$(pin 7500 "$(adv public quince)")")" > "$w/c/away"
done
echo "== a full LUKS2 header"
two() { printf '{"t":1,"pins":{"tang":[%s,%s]}}' "$1" "$2"; }
hp=$(pin 7501 "$(adv home quince)"); ap=$(pin 7500 "$(adv public quince)")
two "$hp" "$hp" > "$w/c/home"; two "$ap" "$ap" > "$w/c/away"
c "rm -rf disk st said; mkdir st; truncate -s 40M disk; cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file pw disk
   clevis luks bind -y -k pw -d disk sss \"\$(cat home)\" && cp home st/unlock.json && sha256sum < home | cut -d' ' -f1 > st/unlock.sum && echo 1 > st/unlock.slot; echo x > st/boot.sum" 2>/dev/null
c 'away "$(cat away)"'; echo "two Tang servers at home, two masters: $(lists), $(used) of 12288 bytes"; [ "$(lists | wc -w)" = 2 ]; check $? "both have room"
t home new quince; hp=$(pin 7501 "$(adv home quince)"); two "$hp" "$hp" > "$w/c/home2"
c 'unlocked "$(cat home2)"; away "$(cat away)"'; t home done quince; h=$(cat "$w/c/st/unlock.slot")
opens "$h" && [ "$(lists | wc -w)" = 2 ]; check $? "a new binding for home: the second one made room, and is there again ($(lists))"
[ -s "$w/c/said" ] && sed 's/^/     /' "$w/c/said"
if [ "$fails" = 0 ]; then echo "away-slot: all passed"; else echo "away-slot: $fails FAILED"; exit 1; fi
}
