#!/bin/bash
# Open a backup (backlog 604) from the control node's question to the real restic and back: `kiwi-server backups NETWORK lime
# --open`, a stand-in for ssh that runs what it is given on this machine, the module's backup-open.sh as it is rendered, restic in
# its container, a repository made here as the backup app makes one. lime itself does not exist. As root on a test machine with
# podman; nothing outside its own folder is touched, and no more than some MB written.
#
#   tests/drills/open-backup.sh [backup-open.sh.j2]      (default: the vendored module's; MANY=100001: also a folder that large)
set -uo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
j2=${1:-$here/modules/backup-server/backup-open.sh.j2}
tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/open-backup.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
fails=0; is() { if [[ $2 == "$3" ]]; then echo "ok    $1"; else echo "WRONG $1: ${3:0:400} (wanted ${2:0:400})"; fails=$((fails + 1)); fi; }
# (a jump host: the name pear.home is asked for there, and nothing here looks it up)
export KIWI_SSH_JUMP=drill PYTHONPATH=$here/lib KIWI_SERVER_HOME=$here KIWI_FROM_APP=1 KIWI_RUN=$tmp PATH=$tmp/bin:$PATH
mkdir -p "$tmp"/{bin,secrets,docker/kiwi,store,src/nextcloud,src/family}
head -c 32 /dev/urandom > "$tmp/secrets/seed"
cat > "$tmp/bin/ssh" <<'S'
#!/bin/bash
echo "$*" >> "$(dirname "$0")/ssh.log"
last=${*: -1}; exec bash -c "${last#sudo }"
S
chmod +x "$tmp/bin/ssh"
cat > "$tmp/fleet.yaml" <<F
fleet: drill
defaults: {domain: home, timezone: Europe/Berlin, admin: {user: core}}
hosts:
  lime:
    role: node
    node: {modules: [vpn-client, reverse-proxy, cloud, backup], cloud: {nextcloud_datadir: /mnt/nextcloud, shared_folders: {Family: /mnt/family}}, backup: {servers: [https://backup.pear.home]}}
  pear:
    role: node
    node: {docker_dir: $tmp/docker, modules: [vpn-client, reverse-proxy, backup-server], backup-server: {data_dir: $tmp/store}}
F
read -r pw image < <(python3 - "$tmp/fleet.yaml" <<'P'
import sys, unittest.mock
from kiwiserver import backup, cli
fleet, roles, ms = cli.load(unittest.mock.Mock(fleet=sys.argv[1], porcelain=True))
for h in fleet.hosts.values(): cli.rolesmod.resolve_settings(roles[h.role], h, ms)
_rt, _repo, image, pw = backup.repository(fleet.hosts["pear"], fleet.hosts["lime"])
print(pw, image)
P
)
python3 - "$j2" "$tmp" "$image" <<'P'
import sys
s = open(sys.argv[1]).read().replace("{% raw %}", "").replace("{% endraw %}", "")
for k, v in {"data_path": sys.argv[2] + "/store", "runtime": "podman", "restic_image": sys.argv[3], "container_prefix": "drill"}.items(): s = s.replace("{{ %s }}" % k, v)
open(sys.argv[2] + "/docker/kiwi/backup-open.sh", "w").write(s)
P
podman pull -q "$image" >/dev/null || exit 1
n=$tmp/src/nextcloud
mkdir -p "$n"/{anna/{files/Photos/{Norway,"it's \"\$(id)\" -x"},files_versions,files_trashbin/{files,keys},files_encryption},ben/files,appdata_oc1x/preview} "$tmp/store/lime.home"
echo key > "$n/anna/files_encryption/k"; echo log > "$n/nextcloud.log"; echo trip > "$tmp/src/family/trip.txt"; echo old > "$n/anna/files_trashbin/files/old.txt.d1766"
echo one > "$n/anna/files/Photos/it's \"\$(id)\" -x/one.jpg"; echo b > "$n"/anna/files/Photos/$'bad\xffname.jpg'; ln -s /etc "$n/anna/files/Photos/etc"
for i in 1 2 3; do echo "$i" > "$n/anna/files/Photos/IMG_$i.jpg"; touch -d "2026-0$i-15 12:00 UTC" "$n/anna/files/Photos/IMG_$i.jpg"; done
restic() { podman run --rm -i --pull=never --network none --security-opt label=disable -v "$tmp/store/lime.home:/repo" -v "$n:/source/mnt/nextcloud:ro" -v "$tmp/src/family:/source/mnt/family:ro" "$image" -r /repo --no-cache "$@" <<<"$pw"; }
podman run --rm -i --pull=never --network none --security-opt label=disable -v "$tmp/store/lime.home:/repo" "$image" -r /repo --no-cache init >/dev/null <<<"$pw"$'\n'"$pw"
night() { # TIME: a finished run of Nextcloud's files
    local id; id=$(restic backup --host lime.home.pending --time "$1" --tag cloud,bulk /source/mnt/nextcloud /source/mnt/family | sed -n 's/^snapshot \([0-9a-f]*\) saved$/\1/p')
    restic rewrite --new-host lime.home "$id" >/dev/null
}
night "2026-12-25 02:14:00.5"; echo 4 > "$n/anna/files/Photos/IMG_4.jpg"; touch -d "2026-12-24 12:00 UTC" "$n/anna/files/Photos/IMG_4.jpg"
[[ -z ${MANY:-} ]] || { mkdir -p "$n/ben/files/many"; (cd "$n/ben/files/many" && seq 1 "$MANY" | xargs touch); }
night "2026-12-26 02:14:00.123456789"
ask() { printf '%s' "$1" | bash "$here/bin/kiwi-server" backups "$tmp/fleet.yaml" lime --open 2>>"$tmp/said"; }
get() { python3 -c 'import json,sys; a=json.load(sys.stdin); a=a.get("answer") or a; print(eval(sys.argv[1]))' "$1"; }
ask '{"what":"open"}' > "$tmp/open"
is "two nights, on pear, lime not asked" "[('pear', 'cloud', 'bulk', [0, 1]), ('pear', 'cloud', 'bulk', [0, 1])] []" "$(get '"%s %s" % ([(b["source"], b["app"], b["kind"], sorted(r["root"] for r in b["roots"])) for b in a["backups"]], a["missed"])' < "$tmp/open")"
new=$(get 'a["backups"][0]["id"]' < "$tmp/open") old=$(get 'a["backups"][1]["id"]' < "$tmp/open")
root=$(ask '{"what":"ls","app":"cloud"}' | get 'a["root"]')
is "the people alone" "['anna', 'ben']" "$(ask '{"what":"ls","app":"cloud"}' | get '[e["name"] for e in a["entries"]]')"
ls() { ask '{"what":"ls","app":"cloud","source":"pear","id":"'"$1"'","root":'"$root"',"path":'"$2"'}'; }
is "Photos, newest first" "it's \"\$(id)\" -x|Norway|IMG_4.jpg|IMG_3.jpg|IMG_2.jpg|IMG_1.jpg" "$(ls "$new" '["anna","files","Photos"]' | get '"|".join(e["name"] for e in a["entries"] if e["name"] != "etc" and "bad" not in e["name"])')"
is "the shared folder, which restic lists first" "0 ['trip.txt']" "$(ask '{"what":"ls","app":"cloud","source":"pear","id":"'"$new"'","root":0}' | get '"%s %s" % (a["root"], [e["name"] for e in a["entries"]])')"
is "the night before has no IMG_4" "False" "$(ls "$old" '["anna","files","Photos"]' | get '"IMG_4.jpg" in [e["name"] for e in a["entries"]]')"
is "a link and a name that is no UTF-8 do not open" $'[(\'bad\ufffdname.jpg\', \'file\', False), (\'etc\', \'link\', False)]' "$(ls "$new" '["anna","files","Photos"]' | get 'sorted((e["name"], e["type"], e["opens"]) for e in a["entries"] if e["name"] == "etc" or "bad" in e["name"])')"
is "a folder of quotes, a dollar and a dash" "['one.jpg']" "$(ls "$new" '["anna","files","Photos","it'"'"'s \"$(id)\" -x"]' | get '[e["name"] for e in a["entries"]]')"
is "through the link" 404 "$(ls "$new" '["anna","files","Photos","etc"]' | get 'a["status"]')"
is "the deleted files, and not their keys" "['files']" "$(ls "$new" '["anna","files_trashbin"]' | get '[e["name"] for e in a["entries"]]')"
for p in '["anna","files_encryption"]' '["appdata_oc1x"]'; do is "refused: $p" 403 "$(ls "$new" "$p" | get 'a["status"]')"; done
is "a backup that is not there" 404 "$(ls "${new//[0-9]/0}" '[]' | get 'a["status"]')"
is "its password is in no command" "" "$(grep -F -e "$pw" "$tmp/bin/ssh.log" "$tmp/said" 2>/dev/null)"
is "no lock and no container left" "0 0" "$(find "$tmp/store/lime.home/locks" -type f | wc -l) $(podman ps -aq --filter name=drill-backup-open | wc -l)"
if [[ -n ${MANY:-} ]]; then
    at=$(date +%s%N)
    ls "$new" '["ben","files","many"]' | get '"%s %s" % (a.get("status"), (a.get("count") or {}).get("files"))'
    echo "      ($MANY entries: $((($(date +%s%N) - at) / 1000000)) ms)"
fi
mv "$tmp/store/lime.home" "$tmp/store/away"
is "the repository is gone" 404 "$(ls "$new" '[]' | get 'a["status"]')"
(( fails == 0 )) && echo "open-backup: all as it should be, with $image" || { echo "open-backup: $fails WRONG"; tail -n 5 "$tmp/said"; exit 1; }
