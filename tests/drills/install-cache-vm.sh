#!/usr/bin/env bash
# A Debian install takes its packages through the site's cache while it answers, and straight from
# the mirror while it is off (debian.py's probe in partman/early_command; backlog 43). Tried in a VM.
#
# A throwaway network of two on QEMU's own network (10.0.2.0/24): `store` with the cache app at
# 10.0.2.4 (QEMU forwards it to VMHOST's 127.0.0.1:3142, where a small logging proxy stands in for the
# cache; it is never installed) and `kumquat`, Debian, installed from its media:
#   1. with the proxy answering: the install goes through it (the proxy saw Debian's packages), and
#      the installed system keeps no fixed proxy in /etc/apt/apt.conf
#   2. with the proxy off: media made again still install, straight from the mirror
#
#   VMHOST=sh3 tests/drills/install-cache-vm.sh [WORKDIR]
#
# Touches no fleet but its own (WORKDIR/fleet, keys as plain files: a test) and no machine but its
# VM (VMHOST:/mnt/nvme_2tb/share/virt/kiwi-install-cache). About 40 minutes, 2 GB for the VM.
set -u
{
here=$(cd "$(dirname "$0")/../.." && pwd)

w=${1:-$HOME/kiwi-vm/install-cache}
VMHOST=${VMHOST:-}
VD=${VD:-$([ -n "$VMHOST" ] && echo "/mnt/nvme_2tb/share/virt/kiwi-install-cache" || echo "$w/vm")}
PSSH=${PSSH:-18342}
mkdir -p "$w"; cd "$w" || exit 2
ks=("$here/bin/kiwi-server")
admin=core; KEY=$w/fleet/secrets/admin_ed25519
# shellcheck source=tests/drills/lib-desktop-vm.sh
. "$here/tests/drills/lib-desktop-vm.sh"
proxy_stop() { vh '[ -s proxy.pid ] && kill $(cat proxy.pid) 2>/dev/null; rm -f proxy.pid; true'; }
trap 'vm_stop; proxy_stop' EXIT
vh_prepare || { say "FAIL no UEFI firmware on ${VMHOST:-this computer}"; exit 1; }
start() {   # LOG media|disk
    local log=$1 cd=""
    [ "$2" = media ] && cd="-drive if=none,id=cd,format=raw,readonly=on,file=media.iso -device ide-cd,drive=cd,bootindex=0"
    vm_stop
    vh "rm -f '$log' serial.sock; qemu-system-x86_64 -enable-kvm -machine q35 -cpu host -smp 2 -m 2048 \
        -drive if=pflash,format=raw,readonly=on,file=${OVMF_PAIR%%:*} -drive if=pflash,format=raw,file=vars.fd $cd \
        -drive if=none,id=disk,format=qcow2,file=disk.qcow2 -device virtio-blk-pci,drive=disk,bootindex=1 \
        -nic 'user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$PSSH-:22,guestfwd=tcp:10.0.2.4:3142-cmd:nc 127.0.0.1 3142' \
        -display none -chardev socket,id=s0,path=serial.sock,server=on,wait=off,logfile='$log' -serial chardev:s0 \
        -monitor unix:monitor.sock,server=on,wait=off -daemonize -pidfile qemu.pid"
}
ask() { local out rc n=24; while [ "$n" -gt 0 ]; do out=$(vssh "$1" 2>/dev/null); rc=$?
        [ "$rc" != 255 ] && { printf '%s' "$out"; return 0; }; sleep 5; n=$((n - 1)); done; return 1; }
off_within() { local n=$1; while [ "$n" -gt 0 ] && vm_running; do sleep 10; n=$((n - 10)); done; ! vm_running; }
build() {   # the media, from the fleet as it is: a new id each time
    "${ks[@]}" build fleet/fleet.yaml kumquat >build.log 2>&1 || return 1
    iso=$(find fleet -name "kumquat*.iso" | head -1)
    [ -s "$iso" ] && vh_put "$iso" media.iso
}
install() { # the install from fresh media onto an empty disk; it switches itself off when done
    build || return 1
    vh "rm -f disk.qcow2 vars.fd; qemu-img create -q -f qcow2 disk.qcow2 20G; cp '${OVMF_PAIR##*:}' vars.fd"
    start "$1" media
    off_within 2400
}

# the cache's stand-in on VMHOST: a forward proxy for Debian's own servers that writes what it was asked
cat > proxy.py <<'EOF'
import http.server, shutil, socketserver, sys, urllib.error, urllib.request
host, port, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.path.startswith("http://") and self.path.split("/")[2] in ("deb.debian.org", "security.debian.org")
        with open(log, "a") as f:
            f.write("%s %s\n" % ("GET" if ok else "DENY", self.path))
        if not ok:
            return self.send_error(403)
        try:
            r = urllib.request.urlopen(urllib.request.Request(self.path, headers={"User-Agent": "kiwi-drill"}), timeout=60)
        except urllib.error.HTTPError as e:
            return self.send_error(e.code)
        except Exception:
            return self.send_error(502)
        self.send_response(r.status)
        for k in ("Content-Type", "Content-Length", "Last-Modified"):
            if r.headers.get(k):
                self.send_header(k, r.headers[k])
        self.end_headers()
        shutil.copyfileobj(r, self.wfile)
    def log_message(self, *a):
        pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
S((host, port), H).serve_forever()
EOF

# ---- a network of two: the cache's machine and the one to install -----------------------------
rm -rf fleet; mkdir -p fleet
cat > answers.json <<EOF
{"domain": "home", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": "none",
 "lan_subnet": "10.0.2.0/24", "lan_gateway": "10.0.2.2",
 "nodes": [{"name": "kumquat", "preset": "minimal", "address": "10.0.2.15", "target": "debian"},
           {"name": "store", "preset": "minimal", "address": "10.0.2.4", "target": "debian"}]}
EOF
"${ks[@]}" init fleet/fleet.yaml --answers answers.json --no-store >init.log 2>&1; rc=$?
check "$rc" "a network of two made (init)"; [ "$rc" = 0 ] || { tail -3 init.log; exit 1; }
python3 - fleet/fleet.yaml <<'EOF'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
h = d["hosts"]["kumquat"]
h["install"] = {"on_done": "poweroff"}
h["encryption"] = False                     # the cache is what is tried here: no LUKS prompt at its first start
h.setdefault("debian", {})["encrypt"] = False
h.pop("unlock", None)
h["disk"] = "auto"
h.setdefault("network", {})["dns"] = ["10.0.2.3"]      # QEMU's own network answers names there
s = d["hosts"]["store"]
node = s.setdefault("node", {})
node["modules"] = sorted(set(node.get("modules") or []) | {"reverse-proxy", "cache"})
node["cache"] = {"apt": True}
open(sys.argv[1], "w").write(yaml.safe_dump(d, sort_keys=False))
EOF
admin=$(python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["defaults"]["admin"]["user"])' fleet/fleet.yaml)
vh_put proxy.py proxy.py

# ---- 1. the cache answers ----------------------------------------------------------------------
proxy_stop
vh "rm -f proxy.log; nohup python3 proxy.py 127.0.0.1 3142 proxy.log >/dev/null 2>&1 & echo \$! > proxy.pid"
t0=$(date +%s)
install with.log; rc=$?
check "$rc" "installed with the cache answering ($(( $(date +%s) - t0 )) s)"; [ "$rc" = 0 ] || { tail -5 build.log; exit 1; }
seed=$(find fleet -name "kumquat*preseed*" -o -name "preseed.cfg" | head -1)
grep -q 'P=http://10.0.2.4:3142; if http_proxy=$P wget' "${seed:-/dev/null}"; check $? "its preseed tries the cache (${seed:-no preseed found})"
debs=$(vh "grep -c '^GET .*\.deb$' proxy.log 2>/dev/null || echo 0")
[ "${debs:-0}" -gt 20 ]; check $? "the install took its packages through the cache (${debs:-0} packages)"
vh "grep -c '^DENY' proxy.log 2>/dev/null" | sed 's/^/    refused (not Debian): /'
start first.log disk
up_within 900; check $? "it starts from its disk and answers"
fixed=$(ask 'grep -h "Acquire::http::Proxy " /etc/apt/apt.conf /etc/apt/apt.conf.d/* 2>/dev/null | grep -v Auto-Detect | wc -l')
[ "${fixed:-1}" = 0 ]; check $? "no fixed proxy left in the installed system (${fixed:-no answer} lines)"
vssh 'sudo systemctl poweroff' 2>/dev/null; off_within 120 || vm_stop

# ---- 2. the cache is off -----------------------------------------------------------------------
proxy_stop; vh "rm -f proxy.log"
t0=$(date +%s)
install without.log; check $? "installed with the cache off, straight from the mirror ($(( $(date +%s) - t0 )) s)"
vh "test ! -s proxy.log"; check $? "nothing went through it"
vm_stop
say "$([ "$fails" = 0 ] && echo "all passed" || echo "$fails failed")"
exit "$fails"
}
