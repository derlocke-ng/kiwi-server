#!/usr/bin/env bash
# The lab proof of rotating the CA and a master's WireGuard key (docs/design/rotate-ca-vpn.md), on the network of
# tests/drills/engine-lab.sh (its control node on this checkout: engine-lab.sh image). Lab values only.
#
#   rotate-lab.sh cas                 keeps the lab CA's certificates of now apart (public): $L/rot/ca-<fingerprint>.pem,
#                                     the one that signs as $L/rot/new.pem, the one before (while a rotation is under
#                                     way) as $L/rot/old.pem
#   rotate-lab.sh ca-check FILE       from ctl, with only the CA certificate(s) in FILE trusted: each machine's web
#                                     address answers (HTTP status) or the TLS check fails (000 and curl's reason)
#   rotate-lab.sh trust               what each machine and desk1 trusts: certificates in the system's kiwiCA file and
#                                     in the agent's own copy
#   rotate-lab.sh next                where the announcement of a new WireGuard key is: each machine's pieces, desk1's profile
#   rotate-lab.sh tunnels [SECONDS]   every 10 s, whether gate (10.59.0.1) answers through ctl's and deb2's kiwi-mesh-a
#                                     and desk1's connection to it, until all answer or SECONDS (default 600) are over
#   rotate-lab.sh said                what the agents said about the WireGuard key (journal, last hour)
#   rotate-lab.sh page                the control page's Lost controller rows (from inside kn-control, logged in)
#   rotate-lab.sh now NAME...         the control page's *Now* for each machine (what waits for its maintenance window
#                                     restarts now: a new certificate's nginx), as a person presses it
#   rotate-lab.sh reports             what each agent last told the control node for a rotation (agent, CA fingerprints,
#                                     WireGuard keys, announced keys, its VPN server's key), from inside kn-control
#   rotate-lab.sh pids                each machine's nginx: its main process (a reload keeps it, a restart does not), when
#                                     it started, and what waits for the maintenance window
#   rotate-lab.sh job ACTION [AT] [MODULE]  a step as the control page's button starts it (POST /run; "-": none): what the page
#                                     says (a refusal, or the task), then the task's end and its last lines
#   rotate-lab.sh steps               the control node's rotation_steps: who each step waits for, when it comes by itself
#   rotate-lab.sh push                the lab copy to the control node over SSH (control push --by-ssh --force)
#   rotate-lab.sh rot ARGS...         kiwi-server rotate on the lab copy, its sync with the control node left out (the
#                                     lab's control node API is not reachable from here: `push` does it)
set -u
here=$(cd "$(dirname "$0")" && pwd)
L=${KIWI_LAB_DIR:-/run/user/1000/kiwi-lab}
LAB="bash $here/engine-lab.sh"
CTL=${LAB_CTL:-10.79.0.20}
DESK=${LAB_DESK:-10.79.0.172}
NODES=${LAB_NODES:-"10.79.0.20 10.79.0.21"}
ALL=${LAB_MACHINES:-"192.168.122.250 192.168.122.251 10.79.0.20 10.79.0.21"}
NAMES=${LAB_NAMES:-"control.ctl.lab pastebin.lab deb2.lab gate.lab"}
mkdir -p -m 0700 "$L/rot"
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
desk() { ssh -o ControlMaster=no -o ControlPath=none -o BatchMode=yes -o ConnectTimeout=15 -o ProxyJump=sh3 -o IdentitiesOnly=yes \
    -i "$L/secrets/admin_ed25519" -o UserKnownHostsFile="$L/desk_known" -o StrictHostKeyChecking=accept-new "kiwi@$DESK" "$@"; }

case ${1:-} in
cas)
    pem="$L/secrets/ca/kiwiCA.pem"
    [ -f "$pem" ] || { echo "the lab's secret store is closed: engine-lab.sh kiwi secrets unlock ..." >&2; exit 1; }
    awk '/BEGIN CERT/{n++} {print > (dir "/part" n ".pem")}' dir="$L/rot" "$pem"
    cp "$L/rot/part1.pem" "$L/rot/new.pem"
    if [ -f "$L/rot/part2.pem" ]; then cp "$L/rot/part2.pem" "$L/rot/old.pem"; fi
    for p in "$L"/rot/part*.pem; do
        fp=$(openssl x509 -in "$p" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | cut -c1-12)
        mv "$p" "$L/rot/ca-$fp.pem"
        say "ca-$fp: $(openssl x509 -in "$L/rot/ca-$fp.pem" -noout -subject | sed 's/.*CN *= *//'), $(openssl x509 -in "$L/rot/ca-$fp.pem" -noout -text | grep -m1 -E 'Public Key Algorithm' | sed 's/.*: //')"
    done ;;
ca-check)
    f=${2:?a file of CA certificates}
    # only these: curl on Debian also reads the system's folder of CAs unless it is given another one (an empty one)
    $LAB on "$CTL" 'cat > /tmp/rot-ca.pem; mkdir -p /tmp/rot-none' < "$f"
    for n in $NAMES; do
        printf '%-18s ' "$n"
        $LAB on "$CTL" "o='--cacert /tmp/rot-ca.pem --capath /tmp/rot-none'; c=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \$o https://$n/ 2>/dev/null); \
            i=\$(echo | openssl s_client -connect $n:443 -servername $n 2>/dev/null | sed -n 's/^ *i:.*CN *= *//p' | head -n 1); \
            if [ \"\$c\" = 000 ]; then echo \"000 \$(curl -sS -o /dev/null --max-time 10 \$o https://$n/ 2>&1 | head -n 1 | cut -c1-90) (issued by \$i)\"; else echo \"\$c (TLS checked; issued by \$i)\"; fi"
    done
    $LAB on "$CTL" 'rm -rf /tmp/rot-ca.pem /tmp/rot-none' ;;
trust)
    for a in $ALL; do
        printf '%-16s ' "$a"
        $LAB on "$a" 'f=$(ls /usr/local/share/ca-certificates/kiwiCA.crt /etc/pki/ca-trust/source/anchors/kiwiCA.pem 2>/dev/null | head -n 1); \
            printf "system %s CA certs, agent %s; curl with the system trust to control.ctl.lab: %s\n" \
            "$(grep -c BEGIN "$f" 2>/dev/null)" "$(sudo grep -c BEGIN /etc/kiwi-server/agent/ca.pem 2>/dev/null)" \
            "$(curl -s -o /dev/null -w %{http_code} --max-time 10 https://control.ctl.lab/api/ca)"'
    done
    printf '%-16s ' desk1
    desk 'f=$(ls /etc/pki/ca-trust/source/anchors/kiwi-*.pem 2>/dev/null | head -n 1); \
        printf "system %s CA certs, agent %s; curl with the system trust to control.ctl.lab: %s\n" \
        "$(grep -c BEGIN "$f" 2>/dev/null)" "$(sudo grep -c BEGIN /etc/kiwi-client/ca.pem 2>/dev/null)" \
        "$(curl -s -o /dev/null -w %{http_code} --max-time 10 https://control.ctl.lab/api/ca)"' ;;
next)
    for a in $ALL; do
        printf '%-16s ' "$a"
        $LAB on "$a" 'e=/var/lib/kiwi-server/engine; c=$(sudo cat $e/current 2>/dev/null | tr " " "-"); \
            sudo cat "$e/$c/kiwi/wireguard-next" 2>/dev/null | cut -c1-60 | tr "\n" " "; echo "(pieces ${c:0:10})"'
    done
    printf '%-16s ' desk1
    desk 'sudo cat /var/lib/kiwi-client/vpn-next 2>/dev/null | cut -c1-60 | tr "\n" " "; echo "(agent $(sudo sed -n "s/^VERSION=//p" /usr/local/sbin/kiwi-client-agent))"' ;;
tunnels)
    limit=${2:-600}; t0=$SECONDS
    while :; do
        line=""; all=1
        for a in $NODES; do
            if $LAB on "$a" 'ping -c 1 -W 2 -I kiwi-mesh-a 10.59.0.1 >/dev/null 2>&1' 2>/dev/null; then line+="$a:yes "; else line+="$a:no "; all=0; fi
        done
        # desk1: through its connection to gate, the one its range is routed into (its first or its second)
        if desk 'c=$(ip -o -4 route show to 10.59.0.0/16 | sed -n "s/.* dev \([^ ]*\).*/\1/p" | head -n 1); [ -n "$c" ] && ping -c 1 -W 2 -I "$c" 10.59.0.1 >/dev/null 2>&1' 2>/dev/null; then
            line+="desk1:yes"; else line+="desk1:no"; all=0; fi
        say "+$((SECONDS - t0))s gate through the tunnels: $line"
        [ "$all" = 1 ] && break
        [ $((SECONDS - t0)) -ge "$limit" ] && { say "not all answer after $limit s"; exit 1; }
        sleep 10
    done ;;
said)
    for a in $NODES; do
        echo "== $a"; $LAB on "$a" 'sudo journalctl -t kiwi-agent --since -1h --no-pager -o short-iso | grep -i -E "wireguard|runs the pieces" | tail -n 6 | cut -c1-220'
    done
    echo "== desk1"; desk 'sudo journalctl -t kiwi-client-agent --since -1h --no-pager -o short-iso | grep -i -E "wireguard|profile|agent is version|CA" | tail -n 8 | cut -c1-220' ;;
page)
    cat > "$L/rot/page.py" <<'PY'
import re, sys, urllib.request, urllib.parse, urllib.error, html
pw = sys.stdin.readline().rstrip("\n")
B = "http://127.0.0.1:8740"
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None
op = urllib.request.build_opener(Stay)
def ask(path, form=None, cookie=""):
    req = urllib.request.Request(B + path, data=urllib.parse.urlencode(form).encode() if form is not None else None,
                                 headers={"Origin": "null", "Cookie": cookie})
    try:
        r = op.open(req, timeout=120); return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
st, h, _ = ask("/login", {"password": pw})
cookie = (h.get("set-cookie") or "").split(";")[0]
st, h, body = ask("/controllers", cookie=cookie)
text = body.decode(errors="replace")
lost = text[text.find('id="lost"'):text.find('id="ssh"')]
lost = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", lost, flags=re.S)
for line in re.sub(r"<[^>]+>", "\n", lost).splitlines():
    line = html.unescape(line).strip()
    if line:
        print(line)
PY
    $LAB on "$CTL" 'cat > /tmp/rot-page.py && sudo podman cp /tmp/rot-page.py kn-control:/tmp/rot-page.py; rm -f /tmp/rot-page.py' < "$L/rot/page.py"
    printf '%s\n' "${LAB_CONTROL_PASSWORD:-kiwilab-control1}" | $LAB on "$CTL" 'sudo podman exec -i kn-control python3 /tmp/rot-page.py' ;;
now)
    shift
    cat > "$L/rot/now.py" <<'PY'
import re, sys, urllib.request, urllib.parse, urllib.error
pw = sys.stdin.readline().rstrip("\n")
B = "http://127.0.0.1:8740"
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None
op = urllib.request.build_opener(Stay)
def ask(path, form=None, cookie=""):
    req = urllib.request.Request(B + path, data=urllib.parse.urlencode(form).encode() if form is not None else None,
                                 headers={"Origin": "null", "Cookie": cookie})
    try:
        r = op.open(req, timeout=120); return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
st, h, _ = ask("/login", {"password": pw})
cookie = (h.get("set-cookie") or "").split(";")[0]
for name in sys.argv[1:]:
    page = ask("/hosts/" + name, cookie=cookie)[2]
    csrf = re.search(rb'name="csrf" value="([^"]+)"', page).group(1).decode()
    print(name, "Now:", ask("/hosts/%s/now" % name, {"csrf": csrf}, cookie)[0])
PY
    $LAB on "$CTL" 'cat > /tmp/rot-now.py && sudo podman cp /tmp/rot-now.py kn-control:/tmp/rot-now.py; rm -f /tmp/rot-now.py' < "$L/rot/now.py"
    printf '%s\n' "${LAB_CONTROL_PASSWORD:-kiwilab-control1}" | $LAB on "$CTL" "sudo podman exec -i kn-control python3 /tmp/rot-now.py $*" ;;
reports)
    $LAB on "$CTL" 'sudo podman exec kn-control sh -c '"'"'r=$(ls -d /run/kiwi/kiwi-control-*/reports /dev/shm/kiwi-control-*/reports 2>/dev/null | head -n 1); \
        for f in "$r"/*.txt "$r"/clients/*.txt; do [ -f "$f" ] || continue; n=$(basename "$f" .txt); \
            printf "%-7s %s\n" "$n" "$(grep -E "^(kiwi-engine )?(agent|ca|wg|next|server|held)( |$)" "$f" | sed "s/^kiwi-engine //" \
                | awk "{l=\$1; for (i = 2; i <= NF; i++) l = l \" \" substr(\$i, 1, 8); printf \"%s; \", l}")"; done'"'" ;;
pids)
    for a in $ALL 10.79.0.22 10.79.0.23; do
        printf '%-16s ' "$a"
        $LAB on "$a" 'c=$(sudo podman ps --format "{{.Names}}" | grep -m1 -- -nginx); printf "%s pid %s since %s; held: %s\n" "$c" \
            "$(sudo podman inspect -f "{{.State.Pid}}" "$c")" "$(sudo podman inspect -f "{{.State.StartedAt}}" "$c" | cut -c12-19)" \
            "$(sudo cat /etc/kiwi-server/restart-pending 2>/dev/null | tr "\n" " ")"'
    done ;;
job)
    shift
    cat > "$L/rot/job.py" <<'PY'
import re, sys, time, json, urllib.request, urllib.parse, urllib.error, html
pw = sys.stdin.readline().rstrip("\n")
action, at, module = [("" if a == "-" else a) for a in (sys.argv[1:] + ["", ""])[:3]]     # "-": none
B = "http://127.0.0.1:8740"
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None
op = urllib.request.build_opener(Stay)
def ask(path, form=None, cookie=""):
    req = urllib.request.Request(B + path, data=urllib.parse.urlencode(form).encode() if form is not None else None,
                                 headers={"Origin": "null", "Cookie": cookie})
    try:
        r = op.open(req, timeout=120); return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
st, h, _ = ask("/login", {"password": pw})
cookie = (h.get("set-cookie") or "").split(";")[0]
csrf = re.search(rb'name="csrf" value="([^"]+)"', ask("/controllers", cookie=cookie)[2]).group(1).decode()
st, h, body = ask("/run", {"csrf": csrf, "action": action, "at": at, "module": module}, cookie)
where = h.get("location") or ""
m = re.search(r"/jobs/([0-9a-f-]+)", where)
if not m:
    text = re.sub(r"<[^>]+>", " ", body.decode(errors="replace"))
    said = [l.strip() for l in html.unescape(text).splitlines() if "waits for" in l or "rror" in l or "refus" in l]
    print("the page answered %s: %s" % (st, " | ".join(said[:3]) or text.strip()[:300]))
    sys.exit(1)
jid = m.group(1)
print("task", jid, flush=True)
for _ in range(240):
    st, h, body = ask("/api/jobs/%s/log?offset=0" % jid, cookie=cookie)
    try:
        j = json.loads(body)
    except ValueError:
        j = {}
    if j.get("state") in ("ok", "failed"):
        print("task %s: %s" % (jid, j["state"]))
        print("\n".join(j.get("text", "").splitlines()[-8:]))
        break
    time.sleep(5)
PY
    $LAB on "$CTL" 'cat > /tmp/rot-job.py && sudo podman cp /tmp/rot-job.py kn-control:/tmp/rot-job.py; rm -f /tmp/rot-job.py' < "$L/rot/job.py"
    printf '%s\n' "${LAB_CONTROL_PASSWORD:-kiwilab-control1}" | $LAB on "$CTL" "sudo podman exec -i kn-control python3 /tmp/rot-job.py $*" ;;
steps)
    $LAB on "$CTL" 'sudo podman exec kn-control python3 -c "
import json, os, glob
from kiwiserver import control
c = control.Control(\"/fleet/fleet.yaml\", run_dir=glob.glob(\"/run/kiwi/kiwi-control-*\")[0])
print(json.dumps(c.rotation_steps(), indent=1))"' ;;
push)
    $LAB kiwi control push "$L/fleet.yaml" --by-ssh --force --identity "$L/recovery.key" ;;
rot)
    shift
    r="$L/control/remote"; aside="$L/control/remote.rotate-lab"
    [ -f "$r" ] && mv "$r" "$aside"
    $LAB kiwi rotate "$L/fleet.yaml" "$@"; rc=$?
    [ -f "$aside" ] && mv "$aside" "$r"
    exit $rc ;;
*)
    sed -n '2,25p' "$0" >&2; exit 2 ;;
esac
