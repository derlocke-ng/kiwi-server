"""Old volume contents put aside by ks_volumes_switch in roles/common/lib.sh.

Only completed copies in kiwi-stack's own record identify an app's volumes. Either side can have
older folders. The job checks what the person saw, then the machine checks it again under the
apply lock. No path from a request or report becomes a deletion target.
"""
import datetime
import hashlib
import re
import shlex

ROOTS = ("/var/lib/docker/volumes", "/var/lib/containers/storage/volumes")
BOOK = "/etc/kiwi-server/volumes-copied"
SIZES = "/run/kiwi-server/volume-left"      # what each folder takes: "PATH ID KIB" a line, measured once in a start
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.left-([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z)")
CHANGED = "The folders have changed. Check the machine again before removing them."

# A folder put aside is _data itself, never a volume with an _data of its own. Do not follow links
# or cross mounts (including bind mounts). Bound the whole scan for the agent's minute report.
_SCAN = r'''
export LC_ALL=C
awk -F '\t' 'NF == 7 && ($2 == "docker" || $2 == "podman") && $6 == "done" {print $3; print $4}' @BOOK@ |
sort -u | while IFS= read -r data; do
    case "$data" in */_data) ;; *) continue ;; esac
    vol=${data%/_data}
    case "${vol%/*}" in @ROOTS@) ;; *) continue ;; esac
    case "${vol##*/}" in ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_.-]*) continue ;; esac
    [ -d "$data" ] && [ "$(realpath -e -- "$data")" = "$data" ] || continue
    for p in "$vol".left-????-??-??T??????Z; do
        [ -d "$p" ] && [ "$(realpath -e -- "$p")" = "$p" ] || continue
        [ ! -e "$p/_data" ] && [ ! -L "$p/_data" ] || continue
        stamp=${p##*.left-}
        printf '%s\n' "$stamp" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z$' || continue
        when=$(printf '%s' "$stamp" | sed -E 's/T(..)(..)(..)Z$/T\1:\2:\3Z/')
        [ "$(date -u -d "$when" +%FT%H%M%SZ)" = "$stamp" ] || continue
        awk -v p="$p/" 'index($5 "/", p) == 1 {exit 1}' /proc/self/mountinfo || continue
        id=$(stat -c '%d:%i:%Z' -- "$p") || exit 1
        size=$(measured "$p" "$id") || @FAILED@
        printf 'volume_left=%s %s %s\n' "$p" "$id" "${size%%[[:space:]]*}"
    done
done
'''.replace("@BOOK@", BOOK).replace("@ROOTS@", "|".join(ROOTS))

# The sizes of millions of files take minutes: too long for a report, and too much to do once a minute. A folder that is not
# measured within a second is measured by a unit of its own, and is in the report after that.
_KNOWN = r'''
measured() {
    awk -v p="$1" -v i="$2" '$1 == p && $2 == i {print $3; found=1; exit} END {exit !found}' @SIZES@ 2>/dev/null && return 0
    mkdir -p "$(dirname @SIZES@)" || return 1
    if kib=$(timeout 1 du -skx -- "$1"); then
        printf '%s %s %s\n' "$1" "$2" "${kib%%[[:space:]]*}" >> @SIZES@
        printf '%s\n' "$kib"
        return 0
    fi
    cat > @SIZES@.sh <<'KIWI_SIZE_EOF'
kib=$(du -skx -- "$1") && printf '%s %s %s\n' "$1" "$2" "${kib%%[[:space:]]*}" >> @SIZES@
KIWI_SIZE_EOF
    systemd-run --quiet --collect --unit=kiwi-volume-left -p Nice=15 -p IOSchedulingClass=idle /bin/sh @SIZES@.sh "$1" "$2" >/dev/null 2>&1
    return 1
}
'''.replace("@SIZES@", SIZES)
_FRESH = '\nmeasured() { du -skx -- "$1"; }\n'


def _look(seconds, sizes, failed):
    return "left=$(timeout %d sh -c %s 2>/dev/null) || left=\n" % (seconds, shlex.quote(sizes + _SCAN.replace("@FAILED@", failed)))


PROBE = 'if [ -s %s ]; then\n%sif [ -n "$left" ]; then printf "%%s\\n" "$left"; fi\nfi\n' % (BOOK, _look(5, _KNOWN, "continue"))

def read(lines):
    out = {}
    for line in lines:
        fields = line.split()
        if len(fields) != 3:
            continue
        path, identity, size = fields
        root, _, name = path.rpartition("/")
        m = NAME.fullmatch(name)
        if root not in ROOTS or not m or len(name) > 255:
            continue
        if not re.fullmatch(r"[0-9]{1,20}:[0-9]{1,20}:[0-9]{1,20}", identity) or not re.fullmatch("[0-9]{1,18}", size):
            continue
        try:
            datetime.datetime.strptime(m[1], "%Y-%m-%dT%H%M%SZ")
        except ValueError:
            continue
        out[path] = {"path": path, "id": identity, "kib": int(size)}
    return list(out.values())


def record(folders):
    return "".join("volume_left=%s %s %d\n" % (f["path"], f["id"], f["kib"]) for f in folders)


def seen(host, folders):
    return hashlib.sha256((host + "\n" + record(folders)).encode()).hexdigest()


def removal_script():
    from . import machineagent, partmove
    return (r'''set -f
stop() { echo "kiwi-stop $1"; exit 0; }
exec 9>@LOCK@
flock -n 9 || stop "An apply is running. Try again when it finishes."
expected=$(cat)
[ -s /etc/kiwi-server/stack.env ] || stop "This machine has no stack."
. /etc/kiwi-server/stack.env
rt=${STACK_RUNTIME:-podman}
case $rt in podman|docker) ;; *) stop "The container runtime is unknown." ;; esac
''' + _look(1800, _FRESH, "exit 1") + r'''
[ -n "$expected" ] && [ "$expected" = "$left" ] || stop "@CHANGED@"
# (the containers last, right before the folders go: the sizes above can take minutes)
base=
# A container of the other runtime can have a bind mount too. Do not start a retired Docker daemon.
runtimes=$rt
if [ "$rt" = docker ]; then
    if command -v podman >/dev/null; then runtimes="docker podman"; fi
elif systemctl is-active --quiet docker.service; then runtimes="podman docker"; fi
all=
for rt in $runtimes; do
''' + partmove.MOUNTS + r'''
    all="$all
$used"
done
used=$all
paths=$(printf '%s\n' "$left" | cut -d' ' -f1 | cut -d= -f2)
for p in $paths; do
    [ -z "$(busy "$p")" ] || stop "A container uses $p. All folders were kept."
done
for p in $paths; do
    if rm -rf --one-file-system -- "$p"; then echo "kiwi-removed path $p"; else echo "kiwi-failed path $p"; fi
done
echo kiwi-done
''').replace("@CHANGED@", CHANGED).replace("@LOCK@", machineagent.APPLY_LOCK)
