#!/usr/bin/env bash
# A key for each machine on each Tang server (lib/kiwiserver/tangkeys.py; docs/design/unlock.md), against two real Tang servers
# in podman and real Clevis bindings on LUKS2 files. No machine, no root. One PASS or FAIL line per check.
#
#   tests/drills/tang-keys.sh [WORKDIR]     (default ~/kiwi-vm/tang-keys; needs podman and, the first time, the Internet)
set -u
{
here=$(cd "$(dirname "$0")/../.." && pwd); w=${1:-$HOME/kiwi-vm/tang-keys}; mkdir -p "$w/c"; cd "$w" || exit 2
image=$(sed -n 's/^ *default: \(ghcr.io.*tang:.*\)/\1/p' "$here/modules/tang/module.yaml"); client=localhost/kiwi-tang-client; fails=0
check() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; fails=$((fails + 1)); fi; }
end() { podman rm -f ktk-1 ktk-2 >/dev/null 2>&1; podman volume rm ktk-1 ktk-2 >/dev/null 2>&1; }
trap end EXIT; end
podman image exists $client || printf 'FROM registry.fedoraproject.org/fedora:latest\nRUN dnf -y -q install --setopt=install_weak_deps=False clevis clevis-luks cryptsetup jose curl\n' \
    | podman build --network host -q -t $client - >/dev/null || exit 2
python3 -c "import sys; sys.path.insert(0, '$here/lib'); from kiwiserver import tangkeys; open('keys.sh', 'w').write(tangkeys.SCRIPT)" || exit 2
up() { podman run -d --name "ktk-$1" --security-opt label=disable -p "127.0.0.1:1750$1:7500" -v "ktk-$1:/db" "$image" >/dev/null; }
t() { local n=$1; shift; podman exec -i "ktk-$n" sh -s -- "$@" < keys.sh; }
c() { podman run --rm --network host --security-opt label=disable -v "$w/c:/w" -w /w $client bash -c "$1"; }
opens() { c "clevis luks pass -d $1.img -s ${2:-1} >/dev/null 2>&1"; }
shuts() { ! opens "$@"; }
up 1; up 2; sleep 3
for n in 1 2; do t $n keys quince lychee quince.now | while read -r _ name _ adv; do printf '%s' "$adv" > "c/$name.$n"; done; done
[ -s c/quince.1 ] && [ -s c/lychee.2 ] && [ -s c/quince.now.2 ]; check $? "each Tang server made a key for each machine"
[ "$(t 1 keys quince | cut -d' ' -f4-)" = "$(cat c/quince.1)" ]; check $? "asked again it is the same key"
[ "$(c 'curl -sf http://127.0.0.1:17501/adv | jose fmt -j- -Og payload -SyOg keys -Alo-')" = 2 ]; check $? "it advertises its own two keys, and no machine's"
c 'set -e; pin() { printf "{\"url\":\"http://127.0.0.1:1750%s\",\"adv\":%s}" $2 "$(cat $1.$2)"; }; printf pw > pw
for m in quince lychee; do rm -f $m.img; truncate -s 32M $m.img; cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 $m.img pw; done
b() { clevis luks bind -y -k pw -d $1.img sss "$2" 2>/dev/null; }
b lychee "{\"t\":1,\"pins\":{\"tang\":[$(pin lychee 1),$(pin lychee 2)]}}"
b quince "{\"t\":2,\"pins\":{\"tang\":[$(pin quince 1),$(pin quince 2)]}}"; b quince "{\"t\":1,\"pins\":{\"tang\":[$(pin quince.now 1),$(pin quince.now 2)]}}"'
check $? "bound while every key is silent: lychee to one of two, quince to both and its emergency key"
shuts lychee && shuts quince && shuts quince 2; check $? "nobody may: both stay shut"
t 1 may 1 1 lychee quince; t 2 may 1 1 lychee quince
opens lychee && opens quince && shuts quince 2; check $? "Automatic: both open, the emergency key is silent"
t 1 may 2 1 quince; opens lychee; check $? "lychee out on one Tang server only: the other one opens it"
t 2 may 2 1 quince; shuts lychee && opens quince; check $? "out on both: lychee stays shut at once, quince opens"
t 2 open 5 lychee >/dev/null; opens lychee; check $? "Unlock disk: lychee opens"
t 2 may 3 1 quince; opens lychee; check $? "another machine's setting changes meanwhile: still open"
t 2 close lychee; shuts lychee; check $? "its minutes are over: shut"
t 1 open 5 quince quince.now >/dev/null; podman stop -t 1 ktk-2 >/dev/null; shuts quince && opens quince 2; check $? "one of the two required is away: its emergency key opens it"
t 1 close quince; shuts quince 2; podman start ktk-2 >/dev/null; sleep 2; check $? "...for its minutes only"
t 1 open 5 lychee >/dev/null; podman kill ktk-1 >/dev/null; podman rm -f ktk-1 >/dev/null; up 1; sleep 3
shuts lychee; check $? "a power cut during the minutes: shut"
podman stop -t 1 ktk-2 >/dev/null; t 1 may 4 1 lychee; podman rm -f ktk-1 >/dev/null; up 1; sleep 3
shuts lychee; check $? "after a start it is silent"
t 1 fill; shuts lychee; check $? "...until it has the newest list"
t 1 may 3 1 >/dev/null; shuts lychee && t 1 may 4 1 lychee >/dev/null; opens lychee; check $? "never an older list; the newest: lychee opens"
podman rm -f ktk-1 >/dev/null; up 1; sleep 3; sed 's/-ge 90 /-ge 2 /' keys.sh > soon.sh; a() { podman exec -i ktk-1 sh -s -- fill < soon.sh; }
a; sleep 3; a >/dev/null; opens lychee; check $? "without the control node: by its list"
podman rm -f ktk-1 >/dev/null; up 1; sleep 3; podman exec ktk-1 touch -d '2020-01-01 00:00:00' /db/machines/may
a; sleep 3; a | grep -q silent; shuts lychee; check $? "...but not by one that nobody confirmed for a day"
t 1 may 5 1 lychee; podman start ktk-2 >/dev/null; sleep 2; t 2 may 5 1 lychee
for n in 1 2; do t $n new lychee; done; opens lychee; check $? "a new key for lychee: the one before opens it until it is bound again"
for n in 1 2; do t $n done lychee; done; shuts lychee; check $? "a stolen lychee: its old key gone, it stays shut"
[ "$(t 1 keys lychee | cut -d' ' -f4-)" != "$(cat c/lychee.1)" ]; check $? "its key is another one"
t 1 said | grep -q '^always:lychee, now:lychee, n:5'; check $? "it says whom it answers for"
t 1 gone quince; ! podman exec ktk-1 sh -c 'ls /db/machines' | grep -q quince; check $? "a machine that left leaves no key"
echo "$fails wrong"; exit $((fails > 0))
} 2>&1
