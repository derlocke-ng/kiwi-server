#!/bin/bash
# Open a backup (backlog 604) from the control node's question to the real restic and back: `kiwi-server backups NETWORK lime
# --open`, a stand-in for ssh that runs what it is given on this machine, the module's backup-open.sh as it is rendered, restic in
# its container, a repository made here as the backup app makes one. lime itself does not exist. As root on a test machine with
# podman; nothing outside its own folder is touched, and no more than some MB written.
#
#   tests/drills/open-backup.sh [backup-open.sh.j2]      (default: the vendored module's; MANY=100001: also a folder that large;
#                                                         GB=5: also a download of so many GB, with the memory it takes)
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
for k, v in {"data_path": sys.argv[2] + "/store", "runtime": "podman", "restic_image": sys.argv[3], "container_prefix": "drill"}.items(): s = s.replace("{{ %s }}" % k, v).replace("{{ %s | shquote }}" % k, v).replace("{{ %s | trim | shquote }}" % k, v)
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
head -c 30000000 /dev/urandom > "$n/ben/files/slow.bin"
if [[ -n ${GB:-} ]]; then           # (the same 100 MB over and over: the repository stays small)
    mkdir -p "$n/ben/files/large"; head -c 100000000 /dev/urandom > "$tmp/block"
    for i in $(seq "$GB"); do for _ in 1 2 3 4 5 6 7 8 9 10; do cat "$tmp/block"; done > "$n/ben/files/large/$i.bin"; done
fi
night "2026-12-26 02:14:00.123456789"; rm -rf "$n/ben/files/large"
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
# downloads: the first line says what comes, then its bytes
load() { ask '{"what":"download","app":"cloud","source":"pear","id":"'"$new"'","root":'"$root"',"path":'"$1"',"names":'"$2"'}'; }
check='import io, json, sys, zipfile
head, _n, body = sys.stdin.buffer.read().partition(b"\n"); head = json.loads(head)
if "answer" not in head: print(head["status"]); sys.exit()
head = head["answer"]; whole = head["length"] == len(body)
if head["type"] == "application/zip":
    z = zipfile.ZipFile(io.BytesIO(body)); print(head["name"], whole, z.testzip(), *sorted(z.namelist()), sep="|")
else: print(head["name"], whole, body.decode().strip(), sep="|")'
got() { load "$@" | python3 -c "$check"; }
P='["anna","files","Photos"]'
is "one file" "IMG_2.jpg|True|2" "$(got "$P" '["IMG_2.jpg"]')"
is "two files and a folder as a ZIP" "Photos.zip|True|None|IMG_1.jpg|IMG_4.jpg|Norway/" "$(got "$P" '["IMG_1.jpg","Norway","IMG_4.jpg"]')"
is "a folder of quotes, a dollar and a dash as a ZIP" "it's _\$(id)_ -x.zip|True|None|one.jpg" "$(got "$P" '["it'"'"'s \"$(id)\" -x"]' | tr '"' _)"
is "six of one folder in one run" "Photos.zip|True|None|IMG_1.jpg|IMG_2.jpg|IMG_3.jpg|IMG_4.jpg|Norway/|it's _\$(id)_ -x/|it's _\$(id)_ -x/one.jpg" "$(got "$P" '["IMG_1.jpg","IMG_2.jpg","IMG_3.jpg","IMG_4.jpg","Norway","it'"'"'s \"$(id)\" -x"]' | tr '"' _)"
is "all of Photos: the link is said, the name that is no UTF-8 is in it" "Photos.zip|True|None|IMG_1.jpg|IMG_2.jpg|IMG_3.jpg|IMG_4.jpg|Norway/|Not in this ZIP.txt|bad_name.jpg|it's _\$(id)_ -x/|it's _\$(id)_ -x/one.jpg" "$(got "$P" '[]' | tr '"' _)"
is "a person and a shared folder" "True" "$(load '[]' '["anna",0]' | python3 -c '
import io, json, sys, zipfile
head = json.loads(sys.stdin.buffer.readline())["answer"]
body = sys.stdin.buffer.read()
with zipfile.ZipFile(io.BytesIO(body)) as z:
    print(head["length"] == len(body) and z.testzip() is None
          and all(z.read("anna/Photos/IMG_%d.jpg" % i) == b"%d\n" % i for i in range(1, 5))
          and z.read("Family/trip.txt") == b"trip\n"
          and not any("encryption" in n or "trashbin" in n for n in z.namelist()))')"
for q in '["anna"] ["files_encryption"]' '["anna"] []' '[] ["appdata_oc1x"]'; do is "no download: $q" 403 "$(got $q)"; done
is "a link alone" 400 "$(got "$P" '["etc"]')"
is "a file that is not there" 404 "$(got "$P" '["gone.jpg"]')"
left() { for _ in $(seq 20); do [[ -z $(podman ps -aq --filter name=drill-backup-open) ]] && break; sleep 1; done; echo "$(podman ps -aq --filter name=drill-backup-open | wc -l) $(find "$tmp/store/lime.home/locks" -type f | wc -l)"; }
is "no container and no lock after the downloads" "0 0" "$(left)"
if [[ -n ${GB:-} ]]; then
    L='["ben","files"]'
    # who asked goes in the middle
    load "$L" '["large"]' | head -c 50000000 >/dev/null
    is "gone in the middle: no container, no lock" "0 0" "$(left)"
    # one that reads slowly, a look and a second download beside it
    (load "$L" '["large"]' | python3 -c '
import sys, time
for _ in range(45): sys.stdin.buffer.read(1000000); time.sleep(1)') & slow=$!
    sleep 12
    at=$(date +%s); is "a look beside a download" "['IMG_4.jpg']" "$(ls "$new" "$P" | get '[e["name"] for e in a["entries"] if e["name"] == "IMG_4.jpg"]')"; echo "      ($(($(date +%s) - at)) s)"
    is "a second download waits, then is told" 429 "$(got "$P" '["IMG_2.jpg"]')"
    echo "      a slow reader: $(ps -eo rss,args | awk '/backups .*--open/ && !/awk/ { if ($1 > a) a = $1 } /[c]onmon/ { if ($1 > b) b = $1 } /[r]estic -r .* dump/ { if ($1 > c) c = $1 } END { printf "kiwi-server %d MB, conmon %d MB, restic %d MB", a / 1024, b / 1024, c / 1024 }')"
    wait "$slow"
    is "it went: no container, no lock" "0 0" "$(left)"
    # all of it, its bytes checked against what was backed up
    python3 - "$tmp" "$GB" "$new" "$root" "$here" <<'P'
import json, struct, subprocess, sys, time
tmp, gb, new, root, here = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), sys.argv[5]
q = {"what": "download", "app": "cloud", "source": "pear", "id": new, "root": root, "path": ["ben", "files"], "names": ["large"]}
p = subprocess.Popen(["bash", here + "/bin/kiwi-server", "backups", tmp + "/fleet.yaml", "lime", "--open"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
p.stdin.write(json.dumps(q).encode()); p.stdin.close(); began = time.monotonic()
head = json.loads(p.stdout.readline())["answer"]; first = time.monotonic() - began
n, most, own = 0, 0, 0
with open(tmp + "/block", "rb") as f: block = f.read()
def exactly(k):
    global n
    out = p.stdout.read(k); n += len(out); return out
good = 0
for _ in range(gb):
    lh = exactly(30); a, b = struct.unpack("<HH", lh[26:30]); name = exactly(a); exactly(b)
    for _ in range(10): good += exactly(len(block)) == block
    exactly(16)
    for x in subprocess.run("ps -eo rss,args", shell=True, capture_output=True, text=True).stdout.splitlines():
        if "restic -r" in x and " dump" in x: most = max(most, int(x.split()[0]))
        if " backups " in x and x.endswith("--open"): own = max(own, int(x.split()[0]))
while exactly(1 << 16): pass
rc = p.wait(); took = time.monotonic() - began
ok = rc == 0 and n == head["length"] and good == 10 * gb
print("%s %d GB whole" % ("ok   " if ok else "WRONG", gb), "(%.1f GB in %d s, first byte after %.1f s, at most kiwi-server %d MB, restic %d MB)" % (
    n / 1e9, took, first, own / 1024, most / 1024))
sys.exit(not ok)
P
    [[ $? == 0 ]] || fails=$((fails + 1))
fi
if [[ -n ${MANY:-} ]]; then
    want=None; (( MANY <= 100000 )) || want=413
    at=$(date +%s%N)
    is "a folder of $MANY entries" "$want" "$(ls "$new" '["ben","files","many"]' | get 'a.get("status")')"
    echo "      ($((($(date +%s%N) - at) / 1000000)) ms)"; at=$(date +%s%N)
    load '["ben","files"]' '["many"]' | python3 -c 'import json, sys, zipfile, io; h = json.loads(sys.stdin.buffer.readline()); b = sys.stdin.buffer.read(); print(h.get("status") or len(zipfile.ZipFile(io.BytesIO(b)).namelist()))' > "$tmp/many" & load=$!
    most=0; while kill -0 "$load" 2>/dev/null; do now=$(ps -eo rss,args | awk '/ backups .*--open$/ { if ($1 > a) a = $1 } END { print a + 0 }'); (( now <= most )) || most=$now; sleep 0.3; done; wait "$load"
    is "... as a ZIP" "$([[ $want == None ]] && echo "$MANY" || echo 413)" "$(cat "$tmp/many" 2>/dev/null)"
    echo "      ($((($(date +%s%N) - at) / 1000000)) ms, kiwi-server at most $((most / 1024)) MB)"
fi
# a prune goes first: kiwi-server's own, against a download to somebody who takes nothing more after a second
(KIWI_RUN=/run load '["ben","files"]' '["slow.bin"]' | python3 -c 'import sys, time; sys.stdin.buffer.read(1000000); time.sleep(30); sys.stdin.buffer.read(); ' ; echo "${PIPESTATUS[0]}" > "$tmp/slow") & slow=$!
for _ in $(seq 60); do pgrep -f 'restic -r /repo .* dump -- .*/slow.bin' >/dev/null && break; sleep 0.5; done; sleep 2
is "a download holds the repository" 1 "$(find "$tmp/store/lime.home/locks" -type f | wc -l)"
is "a prune beside it is done within a minute, and both nights are there, as made and as renamed" "4 True" "$(python3 - "$tmp/fleet.yaml" <<'P'
import sys, time, unittest.mock
from kiwiserver import backup, cli, remote
fleet, roles, ms = cli.load(unittest.mock.Mock(fleet=sys.argv[1], porcelain=True))
for h in fleet.hosts.values(): cli.rolesmod.resolve_settings(roles[h.role], h, ms)
began = time.monotonic()
got = backup.prune_repository(remote.reach(fleet.hosts["pear"]), *backup.repository(fleet.hosts["pear"], fleet.hosts["lime"]))
print(got["kept"], time.monotonic() - began < 60)
print("      (the prune: %.1f s)" % (time.monotonic() - began), file=sys.stderr)
P
)"
wait "$slow"; is "the download says that a prune stopped it" 11 "$(cat "$tmp/slow")"
is "its password is in no command" "" "$(grep -F -e "$pw" "$tmp/bin/ssh.log" "$tmp/said" 2>/dev/null)"
is "no lock and no container left" "0 0" "$(left)"
mv "$tmp/store/lime.home" "$tmp/store/away"
is "the repository is gone" 404 "$(ls "$new" '[]' | get 'a["status"]')"
(( fails == 0 )) && echo "open-backup: all as it should be, with $image" || { echo "open-backup: $fails WRONG"; tail -n 5 "$tmp/said"; exit 1; }
