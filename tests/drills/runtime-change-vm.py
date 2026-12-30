#!/usr/bin/env python3
"""A change of the container runtime by whole applies, on a virtual machine (kiwi-stack's docs/apply.md, "A change of the container
runtime"; docs/design/engine.md, "A question"): what `kiwi-server apply` and the machine agent do, with the apps' data looked at before and after.

    python3 tests/drills/runtime-change-vm.py up
    python3 tests/drills/runtime-change-vm.py held | tight | ssh | agent | backup | data | back | cut | power     (each on the machine as the one before left it)
    python3 tests/drills/runtime-change-vm.py data ssh | data agent       one of its two halves
    python3 tests/drills/runtime-change-vm.py all           every step above, in that order
    python3 tests/drills/runtime-change-vm.py down          the VM, its disk and the drill's network are gone

  held     Docker holds a file and an image change, also with a new bridge MTU, across a power cut and with the registry away
  tight    Docker at 80% disk use, two local image updates, one unhealthy release and power lost during startup
  ssh      `kiwi-server apply` over SSH, Docker to Podman and back, two rounds; ufw is active in the first one
  agent    the same two rounds by the machine agent, which fetches its pieces from the control node
  backup   new versions while the backup server is off. Alone: the app stays on its version, and `--without-backup APP` brings the new
           one. With a change of the runtime: the apply stops, app by app, the answers go with one apply only, and the next one asks again.
           Once over SSH, once by the machine agent
  data     both runtimes have data of an app: the question has the size and the time of both; each of the two answers over SSH and by
           the machine agent. The data that was not chosen is still there
  back     by the machine agent: the runtime is changed and a later step of the same role fails, so the agent goes back to the pieces before
  cut      the connection goes away while the copy is on its way to the disk (150 MB on a disk that takes 12 MB a second): once only
           SSH, once the whole command
  power    the machine's power goes at that moment, once in each direction; the next apply goes through

What must hold after each change: every paste and every tag of Portainer's is there, read from the apps themselves (their HTTPS and their
API), no other container is left on the runtime before, and no copy of kiwi-stack's own is left. A PASS or FAIL line per check; a check of
the data that fails ends the drill at once.

held and tight require a kiwi-stack release with Docker restart holds and one-image-at-a-time updates.
They run on a copy after up and restore the original VM on the host even on a failed check.
Allow space there for a libvirt save and a copy of the disk. Their registry serves images made from the VM's own layers.

The VM (kiwi-runtime, 4 GB of memory, a disk of 7.4 GB) is on libvirt's NAT network `default` of the VM host (VMHOST, default sh3). The throwaway network is
in $XDG_RUNTIME_DIR/kiwi-runtime (its keys are plain files there: a test). It has one machine, off the VPN, with paste, Portainer and the backup.
Its control node and backup server (feijoa) are no machine of their own: this checkout's control page and restic's rest-server, in a
network namespace of the VM with an address of its own. The page runs as a program there and not in its container, and no secret store is
in between."""
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple

VMHOST = os.environ.get("VMHOST", "sh3")
D = os.environ.get("KIWI_RUNTIME_DIR", "/mnt/nvme_2tb/share/virt/kiwi-runtime")
BASE = os.environ.get("KIWI_BASE_IMAGE", "/mnt/nvme_2tb/share/virt/kiwi-lab/debian-13.qcow2")
VM = "kiwi-runtime"
S = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/tmp", "kiwi-runtime")
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KIWI = os.path.join(ROOT, "bin", "kiwi-server")
V = "virsh -c qemu:///system"
MAC = "52:54:00:d1:5c:0a"
HOST, CTL, CTL_AT = "guava", "feijoa", "192.168.122.3"
OLD_PASTE = "docker.io/privatebin/nginx-fpm-alpine:2.1.0"       # (a version before the module's: the step `backup` goes on to that one)
FLEET = os.path.join(S, "fleet", "fleet.yaml")
KEY = os.path.join(S, "fleet", "secrets", "admin_ed25519")
STATE = os.path.join(S, "state.json")
os.makedirs(S, mode=0o700, exist_ok=True)
T = json.load(open(STATE)) if os.path.exists(STATE) else {}
VOLUMES = {"docker": "/var/lib/docker/volumes", "podman": "/var/lib/containers/storage/volumes"}
t0 = time.time()
fails = []

# ---- on the VM: the apps, asked as a person's browser asks them ----------------------------------------------------------
APPS = r'''#!/usr/bin/env python3
"""apps.py write TEXT | look: a paste and a tag of Portainer's; what is there now, as JSON"""
import base64, glob, hashlib, http.client, json, os, socket, ssl, sys, time
net = ssl.create_default_context(cafile="/root/drill/ca.pem")
ME = open("/root/drill/me").read().strip()
class C(http.client.HTTPSConnection):       # (by the machine's address, as a device of its LAN that asked the DNS)
    def connect(self):
        self.sock = net.wrap_socket(socket.create_connection((ME, 443), 20), server_hostname=self.host)
def ask(url, data=None, headers=()):
    c = C(url.split("/")[2], timeout=20)
    c.request("POST" if data is not None else "GET", "/" + url.split("/", 3)[3], data, dict(headers))
    r = c.getresponse()
    body = r.read()
    if r.status >= 400:
        raise OSError("%s: %d %s" % (url, r.status, body[:200]))
    return json.loads(body or b"null")
def again(f, *a, n=40, **k):
    for i in range(n):
        try: return f(*a, **k)
        except (OSError, ValueError) as e: last = e
        time.sleep(3)
    raise last
P, O = "https://paste.guava.home/", "https://portainer.guava.home/"
J = {"X-Requested-With": "JSONHttpRequest", "Content-Type": "application/json"}
def token():
    pw = open(glob.glob("/home/*/docker/kn-portainer/admin-password")[0]).read().strip()
    got = ask(O + "api/auth", json.dumps({"username": "admin", "password": pw}), {"Content-Type": "application/json"})
    return {"Authorization": "Bearer " + got["jwt"], "Content-Type": "application/json"}
def write(text):
    b = lambda n: base64.b64encode(os.urandom(n)).decode()
    ct = b(300)             # (what a browser sends is encrypted: the app takes nothing that can be compressed)
    for i in range(6):      # (PrivateBin takes one paste in ten seconds from an address)
        got = again(ask, P, json.dumps({"v": 2, "adata": [[b(16), b(8), 100000, 256, 128, "aes", "gcm", "zlib"], "plaintext", 0, 0], "ct": ct, "meta": {"expire": "never"}}), J)
        if got.get("status") == 0: break
        time.sleep(4)
    assert got.get("status") == 0, got
    tok = again(token)
    ask(O + "api/tags", json.dumps({"name": text}), tok)
    print(json.dumps({"paste": [got["id"], hashlib.sha256(ct.encode()).hexdigest()], "tag": text}))
def look(ids):
    out = {"pastes": {}, "tags": []}
    for i in ids:
        try:        # (the first waits for an app that is just starting)
            got = again(ask, P + "?pasteid=" + i, headers=J, n=1 if out["pastes"] else 40)
            out["pastes"][i] = hashlib.sha256(got["ct"].encode()).hexdigest() if got.get("ct") else got.get("message")
        except (OSError, ValueError) as e:
            out["pastes"][i] = str(e)[:200]
    tok = again(token)
    out["tags"] = sorted(t["Name"] for t in ask(O + "api/tags", headers=tok))
    print(json.dumps(out))
def watch():
    # One login. No retry can cover up a missed answer. Rotate through the pastes.
    wanted = json.load(open("/root/drill/wanted"))
    ids, tok, n = list(wanted["pastes"]), token(), 0
    end = time.monotonic() + 1850
    while time.monotonic() < end:
        finished = os.path.exists("/root/drill/done")
        i = ids[n % len(ids)]
        got = ask(P + "?pasteid=" + i, headers=J)
        tags = sorted(t["Name"] for t in ask(O + "api/tags", headers=tok))
        if hashlib.sha256(got["ct"].encode()).hexdigest() != wanted["pastes"][i] or tags != sorted(wanted["tags"]):
            raise SystemExit("the paste or tags changed while holding restarts")
        n += 1
        if n == 1: open("/root/drill/ready", "w").close()
        if finished:
            if n < 3: raise SystemExit("no page sample during the apply")
            print("pages answered", n, "times")
            return
        time.sleep(0.3)
    raise SystemExit("timed out watching the pages during the held apply")
if sys.argv[1] == "watch": watch()
elif sys.argv[1] == "write": write(sys.argv[2])
else: look(sys.argv[2:])
'''
# ---- on the VM, in a namespace of its own: the control node's page and the backup server --------------------------------------
CONTROL = r'''#!/usr/bin/env python3
"""ctl.py serve | publish | asks | engine | orders: this checkout's control node over the network in /root/net"""
import json, os, sys
sys.path.insert(0, "/root/kiwi/lib")
os.environ.update(KIWI_SERVER_HOME="/root/kiwi", PYTHONPATH="/root/kiwi/lib")
from kiwiserver import control
c = control.Control("/root/net/fleet.yaml", kiwi_cmd=[sys.executable, "-m", "kiwiserver"], run_dir="/root/ctl")
c.locked = lambda: False            # (the throwaway network has no secret store)
what = sys.argv[1]
if what == "serve":
    word = open("/root/drill/token").read().strip()         # (a controller's token stands for the login: its key is sealed in a secret store)
    c.controller, role = (lambda token: "drill" if token == word else None), c.role_of
    c.role_of = lambda who, *a, **k: "admin" if who == "drill" else role(who, *a, **k)
    import uvicorn
    from kiwiserver import web
    uvicorn.run(web.make_app(c), host="0.0.0.0", port=443, log_level="warning", ssl_keyfile="/root/drill/feijoa.key", ssl_certfile="/root/drill/feijoa.crt")
elif what == "publish":             # the machines' pieces, made now and not with the next report
    c.publish(wait=True)
    print(json.dumps(sorted(c._made_at)))
elif what == "asks": print(json.dumps(c.asked_by("guava")))
elif what == "engine": print(json.dumps(c.engine().get("guava")))
elif what == "orders": print(json.dumps(c.orders("guava")))
'''
AWAY = r'''#!/bin/bash
# the namespace `away`: feijoa at its own address, beside this machine
set -e
me=$(ip -4 -o route get 192.168.122.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p'); [ -n "$me" ]; echo "$me" > /root/drill/me
ip netns del away 2>/dev/null || true
ip netns add away
ip link add away0 type veth peer name eth0 netns away
ip link set away0 up
ip -n away link set lo up; ip -n away link set eth0 up
ip -n away addr add AT/32 dev eth0
ip -n away route add "$me/32" dev eth0
ip -n away route add default via "$me" dev eth0 onlink
ip route replace AT/32 dev away0 src "$me"
'''.replace("AT", CTL_AT)
UNITS = {
    "drill-away.service": "[Unit]\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/bash /root/drill/away.sh\n"
                          "[Install]\nWantedBy=multi-user.target\n",
    "drill-backup.service": "[Unit]\nRequires=drill-away.service\nAfter=drill-away.service\n[Service]\nExecStart=/usr/sbin/ip netns exec away /usr/local/bin/rest-server --path /srv/rest --no-auth "
                            "--listen %s:8443 --tls --tls-cert /root/drill/feijoa.crt --tls-key /root/drill/feijoa.key\nRestart=always\nRestartSec=2\n[Install]\nWantedBy=multi-user.target\n" % CTL_AT,
    "drill-control.service": "[Unit]\nRequires=drill-away.service\nAfter=drill-away.service\n[Service]\nExecStart=/usr/sbin/ip netns exec away /usr/bin/python3 /root/drill/ctl.py serve\n"
                             "Restart=always\nRestartSec=2\n"}


def keep(**kw):
    T.update(kw)
    with open(os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(T, f)


def say(*a):
    print("%5d s " % (time.time() - t0), *a, flush=True)


def check(ok, what, more="", stop=False):
    say("PASS" if ok else "FAIL", what, ("" if ok else "\n         " + str(more)[:2500]))
    if not ok:
        fails.append(what)
        if stop:
            say("the data of an app is not as it was: stopped here")
            sys.exit(2)
    return bool(ok)


def on(cmd, timeout=900, stdin=None):
    """A command on the VM host."""
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", VMHOST, cmd], capture_output=True, text=True, errors="replace", timeout=timeout, input=stdin)
    return r.returncode, (r.stdout + r.stderr).strip()


def vm(script, timeout=600, stdin=None):
    """(exit code, output) of a shell script as root on the VM, by the network's admin key and through the VM host."""
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ProxyJump=" + VMHOST, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + os.path.join(S, "known_hosts"), "-i", KEY, "core@" + T["address"], "sudo bash -c " + shlex.quote(script)]
    try:
        r = subprocess.run(argv, capture_output=True, timeout=timeout, input=stdin if isinstance(stdin, bytes) or stdin is None else stdin.encode())
    except subprocess.TimeoutExpired:
        return 124, "timed out after %d s on the VM: %s" % (timeout, script[:180])
    return r.returncode, "\n".join(x for x in (r.stdout + r.stderr).decode(errors="replace").splitlines() if "Permanently added" not in x).strip()


def must(script, timeout=600, stdin=None):
    rc, out = vm(script, timeout, stdin)
    if rc != 0:
        raise SystemExit("on the VM: %s\n%s" % (script[:300], out[-1500:]))
    return out


def environ():
    e = dict(os.environ, KIWI_SSH_JUMP=VMHOST, KIWI_SSH_REUSE="0", XDG_CONFIG_HOME=os.path.join(S, "config"), XDG_CACHE_HOME=os.path.join(S, "cache"))
    for k in ("SSH_AUTH_SOCK", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"):
        e.pop(k, None)
    return e


def kiwi(*args, timeout=2400):
    r = subprocess.run([KIWI, *args], capture_output=True, text=True, timeout=timeout, env=environ(), stdin=subprocess.DEVNULL)
    return r.returncode, (r.stdout + r.stderr).strip()


def wait(test, limit, every=5):
    began = time.time()
    while time.time() - began < limit:
        if test():
            return round(time.time() - began)
        time.sleep(every)
    return None


def edit(change, fleet=FLEET):
    """The network's file, changed by `change(the machine's entry)`."""
    import yaml
    d = yaml.safe_load(open(fleet))
    change(d["hosts"][HOST])
    with open(os.open(fleet, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(yaml.safe_dump(d, sort_keys=False))


def runtime(rt):
    edit(lambda h: h["node"].__setitem__("runtime", rt))


def apply(*more):
    n = T.get("applies", 0) + 1
    keep(applies=n)
    began = time.time()
    rc, out = kiwi("apply", FLEET, HOST, "--ssh", "core@" + T["address"], *more)
    with open(os.path.join(S, "apply-%02d.log" % n), "w") as f:
        f.write(out + "\n")
    say("apply %02d%s: exit %d after %d s" % (n, " " + " ".join(more) if more else "", rc, time.time() - began))
    return rc, out


# ---- the VM and its network ------------------------------------------------------------------------------------------
def make_fleet():
    import yaml
    d = os.path.join(S, "fleet")
    subprocess.run(["rm", "-rf", d])
    os.makedirs(d, mode=0o700)
    answers = {"domain": "home", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": "none", "lan_subnet": "192.168.122.0/24",
               "lan_gateway": "192.168.122.1", "nodes": [{"name": CTL, "preset": "minimal", "address": CTL_AT, "target": "debian"}]}
    with open(os.path.join(S, "answers.json"), "w") as f:
        json.dump(answers, f)
    rc, out = kiwi("init", FLEET, "--answers", os.path.join(S, "answers.json"), "--no-store")
    if rc != 0:
        raise SystemExit("init failed: " + out[-1500:])
    doc = yaml.safe_load(open(FLEET))
    doc["hosts"][CTL]["node"].update(modules=["reverse-proxy", "control"])
    doc["hosts"][HOST] = {"role": "node", "target": "debian", "debian": {"encrypt": False}, "quiet": ["disk-plain"], "updates": {"enabled": False},
                          "network": {"dhcp": False, "address": "192.168.122.4/24", "gateway": "192.168.122.1"},
                          "node": {"vpn": False, "runtime": "docker", "modules": ["reverse-proxy", "paste", "portainer", "backup"], "paste": {"image": OLD_PASTE},
                                   "backup": {"servers": ["https://backup.%s.home:8443" % CTL]}}}
    with open(os.open(FLEET, os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
        f.write(yaml.safe_dump(doc, sort_keys=False))
    with open(os.path.join(d, "drills.yaml"), "w") as f:
        f.write("allowed: [%s]\n" % HOST)


def cert():
    """feijoa's certificate for the control page and the backup server, by the network's CA."""
    ca = os.path.join(S, "fleet", "secrets", "ca")
    at = os.path.join(S, "feijoa")
    subprocess.run("openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout %s.key -out %s.csr -subj /CN=%s.home 2>/dev/null && "
                   "openssl x509 -req -in %s.csr -CA %s/kiwiCA.pem -CAkey %s/kiwiCA.key -CAcreateserial -days 30 -out %s.crt "
                   "-extfile <(echo 'subjectAltName=DNS:control.%s.home,DNS:control.home,DNS:backup.%s.home') 2>/dev/null" % (at, at, CTL, at, ca, ca, at, CTL, CTL),
                   shell=True, check=True, executable="/bin/bash")
    return at


def up():
    down(quiet=True)
    T.clear()
    make_fleet()
    pub = open(KEY + ".pub").read().strip()
    user = ("#cloud-config\nhostname: guava\nssh_pwauth: false\nusers:\n  - name: core\n    groups: [sudo]\n    shell: /bin/bash\n    sudo: \"ALL=(ALL) NOPASSWD:ALL\"\n"
            "    ssh_authorized_keys: [\"%s\"]\n" % pub)
    on("mkdir -p %s && cat > %s/user-data && printf 'instance-id: %s-%d\\nlocal-hostname: guava\\n' > %s/meta-data" % (D, D, VM, time.time(), D), stdin=user)
    rc, out = on("set -e; cd %s; cp --reflink=auto %s system.qcow2; qemu-img resize -q system.qcow2 7400M; "
                 "xorriso -as mkisofs -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data; virt-install --connect qemu:///system --name %s --memory 4096 --vcpus 4 --cpu host-passthrough "
                 "--boot uefi --import --osinfo linux2022 --graphics none --noautoconsole --network network=default,model=virtio,mac=%s --disk path=%s/system.qcow2,bus=virtio,discard=unmap "
                 "--disk path=%s/seed.iso,device=cdrom >/dev/null" % (D, BASE, VM, MAC, D, D), 600)
    if rc != 0:
        raise SystemExit("the VM: " + out[-800:])

    def answers():
        rc, out = on("%s domifaddr %s --source lease" % (V, VM))
        for a in re.findall(r"(\d+\.\d+\.\d+\.\d+)/", out)[::-1]:
            keep(address=a)
            if vm("true", 12)[0] == 0:
                return True
        return False
    subprocess.run(["rm", "-f", os.path.join(S, "known_hosts")])
    if wait(answers, 420) is None:
        raise SystemExit("the VM does not answer SSH")
    say("the VM answers at", T["address"])
    edit(lambda h: h["network"].__setitem__("address", T["address"] + "/24"))
    vm("cloud-init status --wait >/dev/null 2>&1; true", 300)
    must("export DEBIAN_FRONTEND=noninteractive; apt-get update -q >/dev/null; apt-get install -y -q --no-install-recommends python3-yaml python3-jinja2 python3-fastapi python3-uvicorn "
         "python3-python-multipart python3-pil python3-pycryptodome age openssl ufw curl fdisk >/dev/null 2>&1; apt-get clean; mkdir -p /root/drill /root/kiwi /root/net /srv/rest", 900)


def tree():
    """This checkout for the control node's stand-in."""
    r = subprocess.run(["tar", "czf", "-", "--exclude=__pycache__", "-C", ROOT, "bin", "lib", "roles", "modules", "data", "providers", "kiwi.manifest"], capture_output=True, check=True)
    must("rm -rf /root/kiwi && mkdir -p /root/kiwi && tar xzf - -C /root/kiwi --no-same-owner", stdin=r.stdout)
    for name, text in {"apps.py": APPS, "ctl.py": CONTROL, "away.sh": AWAY}.items():
        must("umask 077; cat > /root/drill/" + name, stdin=text)


def push():
    """The network as it is here, to the control node's stand-in, and the machine's pieces made from it."""
    r = subprocess.run(["tar", "cf", "-", "-C", os.path.join(S, "fleet"), "."], capture_output=True, check=True)
    must("mkdir -p /root/net && tar xf - -C /root/net --no-same-owner", stdin=r.stdout)
    if HOST not in ctl("publish"):
        raise SystemExit("the control node made no pieces for %s" % HOST)


def down(quiet=False):
    on("%s destroy %s >/dev/null 2>&1; %s undefine --nvram %s >/dev/null 2>&1; rm -rf %s" % (V, VM, V, VM, D))
    if not quiet:
        subprocess.run(["rm", "-rf", S])
        say("the VM %s, its disk and the drill's network are gone" % VM)


# ---- what is there ---------------------------------------------------------------------------------------------------
def write(text, record=keep):
    """A paste and a tag, made through the apps; from now on they have to be there."""
    text = "%02d-%s" % (len(T.get("tags") or []), text)         # (a tag's name is there once)
    got = json.loads(must("ip netns exec away python3 /root/drill/apps.py write " + shlex.quote(text), 300).splitlines()[-1])
    record(pastes=dict(T.get("pastes") or {}, **{got["paste"][0]: got["paste"][1]}), tags=(T.get("tags") or []) + [got["tag"]])


def there(when, pastes=None, tags=None, *, also=True, more=""):
    """The apps' data by content, against what was written."""
    pastes, tags = T.get("pastes") if pastes is None else pastes, T.get("tags") if tags is None else tags
    rc, out = vm("ip netns exec away python3 /root/drill/apps.py look " + " ".join(sorted(T.get("pastes") or {})), 400)
    try:
        got = json.loads(out.splitlines()[-1])
    except (ValueError, IndexError):
        got = {"pastes": {}, "tags": [], "said": out[-900:]}
    found = {k: v for k, v in got["pastes"].items() if re.fullmatch(r"[0-9a-f]{64}", str(v))}
    data_ok = rc == 0 and found == pastes and sorted(got["tags"]) == sorted(tags)
    return check(data_ok and also, "%s: the apps have their data (%d pastes, %d tags, read by their pages)" % (when, len(pastes), len(tags)),
                 more if data_ok else {"wanted": [pastes, tags], "got": got}, stop=not data_ok)


def whole(rt, when):
    """The machine runs on `rt`, and on nothing else."""
    other = "docker" if rt == "podman" else "podman"
    out = must("sed -n 's/^STACK_RUNTIME=//p' /etc/kiwi-server/stack.env; %s ps --format '{{.Names}}' | sort | paste -sd' '; if [ %s = podman ]; then podman ps -q; elif systemctl -q is-active docker; then docker ps -q; fi | wc -l; "
               "ls -d %s/kiwi-copy.* %s/kiwi-copy.* 2>/dev/null | wc -l; systemctl is-active kiwi-stack.service; kiwi-stack verify >/dev/null 2>&1; echo $?; "
               "cut -f1,2,6 /etc/kiwi-server/volumes-copied | grep -vc done" % (rt, other, VOLUMES["docker"], VOLUMES["podman"]) + "; true").splitlines()
    check(out[0] == rt and {"kn-paste", "kn-portainer", "kn-nginx"} <= set(out[1].split()) and out[2:7] == ["0", "0", "active", "0", "0"],
          "%s: the stack is up on %s, nothing runs on %s, no copy is left over" % (when, rt.capitalize(), other.capitalize()), out)
    rc, seen = on("for p in 80 443; do timeout 5 bash -c '</dev/tcp/%s/'$p 2>/dev/null && echo open || echo closed; done" % T["address"])
    check(seen.split() == ["open", "open"], "%s: another machine reaches the proxy" % when, seen)
    must("fstrim / || true")


def now():
    return vm("sed -n 's/^STACK_RUNTIME=//p' /etc/kiwi-server/stack.env")[1].strip()


OTHER = {"docker": "podman", "podman": "docker"}


def change(rt, how, *more):
    runtime(rt)
    rc, out = apply(*more)
    check(rc == 0, "%s: the apply goes through" % how, out[-2500:])
    whole(rt, how)
    there(how)


STEPS = {}


def step(f):
    STEPS[f.__name__] = f
    return f


@step
def first():
    rc, out = apply()
    check(rc == 0, "the first apply goes through", out[-2500:])
    at = cert()
    for name, text in {"feijoa.key": open(at + ".key").read(), "feijoa.crt": open(at + ".crt").read(),
                       "ca.pem": open(os.path.join(S, "fleet", "secrets", "ca", "kiwiCA.pem")).read()}.items():
        must("umask 077; cat > /root/drill/" + name, stdin=text)
    tree()
    for name, text in UNITS.items():
        must("cat > /etc/systemd/system/" + name, stdin=text)
    must("docker pull -q docker.io/restic/rest-server:latest >/dev/null; c=$(docker create docker.io/restic/rest-server:latest); docker cp $c:/usr/bin/rest-server /usr/local/bin/; docker rm $c; "
         "docker rmi docker.io/restic/rest-server:latest; grep -q backup.feijoa /etc/hosts || echo '%s backup.%s.home' >> /etc/hosts; systemctl daemon-reload; systemctl enable --now drill-away drill-backup" % (CTL_AT, CTL))
    write("first")
    rc, out = vm("kiwi-stack backup", 900)
    check(rc == 0, "the backup server takes a backup", out[-1500:])
    there("first apply")


# ---- Docker on a copy of the machine ---------------------------------------------------------------------------------
def host_command(cmd, what, limit=300):
    try:
        rc, out = on("set -e; cd " + shlex.quote(D) + "; " + cmd, limit)
    except subprocess.TimeoutExpired:
        raise SystemExit("waited %d s on %s while %s" % (limit, VMHOST, what))
    if rc:
        raise SystemExit("%s on %s: %s" % (what, VMHOST, out[-1200:]))


def booted():
    say("waiting for SSH, kiwi-stack and the backup server on", VM)
    if wait(lambda: vm("true", 12)[0] == 0, 300, 3) is None:
        raise SystemExit("waited 300 s for SSH after starting " + VM)
    if wait(lambda: vm("systemctl is-active -q kiwi-stack && systemctl is-active -q drill-away && systemctl is-active -q drill-backup",
                       12)[0] == 0, 300) is None:
        raise SystemExit("waited 300 s for the stack and backup server: " + vm("systemctl status kiwi-stack drill-backup", 15)[1][-1200:])


def power_cycle():
    host_command("%s destroy %s" % (V, VM), "cutting power", 30)
    host_command("%s start %s" % (V, VM), "restoring power")
    booted()


def role(folder, **settings):
    """Render a private copy of the fleet. Run its script as machineagent.apply_pieces does."""
    fleet = os.path.join(folder, "fleet", "fleet.yaml")
    edit(lambda h: h["node"].update(runtime="docker", **settings), fleet)
    rc, out = kiwi("render", fleet, HOST, "--no-backup", "-o", folder, timeout=300)
    if rc:
        raise SystemExit("rendering the Docker role: " + out[-1200:])
    with open(os.path.join(folder, HOST, HOST + ".role.sh"), "rb") as f:
        return f.read()


def docker_copy(name, run):
    # Save the whole machine, including the backup repository, timers and any Podman data.
    # No disk is copied live. Never overwrite the saved machine of an interrupted drill.
    old, pastes, tags = now(), T["pastes"], T["tags"]
    if old not in OTHER:
        raise SystemExit("expected a running machine from up, got " + old)
    # The copy will cold-boot without the original guest's page cache.
    must("sync", 90)
    save = shlex.quote(os.path.join(D, "before.save"))
    host_command("test ! -e before.save && test ! -e before.qcow2 || exit 1; "
                 "test \"$(%s domblklist %s | awk '$1==\"vda\" {print $2}')\" = \"$PWD/system.qcow2\"; "
                 "%s save %s %s" % (V, VM, V, VM, save), "saving the drill VM")
    try:
        host_command("mv system.qcow2 before.qcow2; cp --reflink=auto before.qcow2 system.qcow2; %s start %s" % (V, VM),
                     "starting a copy of the drill VM")
        booted()
        with tempfile.TemporaryDirectory(dir=S) as folder:
            shutil.copytree(os.path.dirname(FLEET), os.path.join(folder, "fleet"), ignore=shutil.ignore_patterns("output"))
            must("umask 077; cat > /root/drill/apps.py", stdin=APPS)
            if old != "docker":
                must(INSTALL_ROLE + "bash role.sh --force", 1800, role(folder))
            must("systemctl is-active -q kiwi-stack && kiwi-stack verify", 420)
            write(name, T.update)       # the copy's records never go into state.json
            there(name + ", before the changes", also=now() == "docker")
            run(folder)
    except (SystemExit, OSError, ValueError, subprocess.TimeoutExpired) as e:
        if isinstance(e, SystemExit) and e.code == 2:
            raise
        check(False, name + " on the copy of the VM", e)
    finally:
        T.update(pastes=pastes, tags=tags)
        host_command("export LC_ALL=C; if [ \"$(%s domstate %s)\" != 'shut off' ]; then %s destroy %s; fi; "
                     "if test -e before.qcow2; then mv -f before.qcow2 system.qcow2; fi; "
                     "%s restore %s; rm -f before.save" % (V, VM, V, VM, V, save), "restoring the saved VM and disk")
        booted()
        there(name + ", the original VM restored on " + old, also=now() == old)


INSTALL_ROLE = "set -e; cd /root/drill; umask 077; cat > role.sh; "
REG = "127.0.0.1:5139"
STACK = {"kn-paste", "kn-portainer", "kn-nginx"}

# A read-only Docker registry. nginx (already on the machine) serves the V2 ping, manifests by tag
# and digest, and blobs. Build each new image from the running one's layers and a new image config.
# Nothing puts a candidate tag or image into Docker's store ahead of the actual pull.
PUBLISH = r'''
import gzip, hashlib, json, subprocess, sys, tarfile, tempfile
from pathlib import Path
def docker(*args, **kw):
    return subprocess.run(["docker", *args], check=True, timeout=180, **kw)
def blob(data, kind):
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    dest = Path("blobs", digest)
    if not dest.exists(): dest.write_bytes(data)
    return dict(mediaType="application/vnd.docker." + kind, digest=digest, size=len(data))
def base(app):
    if not Path(app).exists():
        ref = docker("inspect", "-f", "{{.Config.Image}}", "kn-" + app, capture_output=True, text=True).stdout.strip()
        with tempfile.TemporaryFile() as f:
            docker("save", ref, stdout=f)
            f.seek(0)
            with tarfile.open(fileobj=f) as t:
                entry, = json.load(t.extractfile("manifest.json"))
                config = json.load(t.extractfile(entry["Config"]))
                layers = []
                for path in entry["Layers"]:
                    data = t.extractfile(path).read()
                    if not data.startswith(b"\x1f\x8b"): data = gzip.compress(data, 1)
                    layers.append(blob(data, "image.rootfs.diff.tar.gzip"))
                Path(app).write_text(json.dumps([config, layers]))
    return json.loads(Path(app).read_text())

Path("blobs").mkdir(exist_ok=True)
manifest_type = "application/vnd.docker.distribution.manifest.v2+json"
locations = []
for spec in sys.argv[1:]:
    app, tag, version = spec.split(":")
    config, layers = base(app)
    c = config["config"]
    c["Labels"] = dict(c.get("Labels") or {}, drill=version)
    if app == "portainer" and tag in ("seed", "live"):
        # Only these throwaway versions opt in. They all run the same Portainer binary.
        c["Labels"]["kiwi.update.go-back"] = "true"
        if version in ("bad", "cut"):
            arg = "--drill-fail-health" if version == "bad" else "--help"
            c["Healthcheck"] = dict(Test=["CMD", "/portainer", arg], Retries=2, StartPeriod=0,
                                    Interval=(2 if version == "bad" else 60) * 10**9, Timeout=5 * 10**9)
    cfg = blob(json.dumps(config).encode(), "container.image.v1+json")
    manifest = blob(json.dumps(dict(schemaVersion=2, mediaType=manifest_type, config=cfg, layers=layers)).encode(),
                    "distribution.manifest.v2+json")
    digest = manifest["digest"]
    for name in (tag, digest):
        locations.append("location = /v2/%s/manifests/%s { default_type %s; add_header Docker-Content-Digest %s; alias /registry/blobs/%s; }"
                         % (app, name, manifest_type, digest, digest))
Path("nginx.conf").write_text("""
events {}
http {
    log_format pulls '$msec $request_time $status $uri';
    access_log /dev/stdout pulls;
    server {
        listen 5000;
        location = /v2/ { add_header Docker-Distribution-Api-Version registry/2.0; return 200 '{}'; }
        location ~ ^/v2/[^/]+/blobs/(sha256:[0-9a-f]+)$ {
            default_type application/octet-stream;
            add_header Docker-Content-Digest $1;
            alias /registry/blobs/$1;
        }
        %s
    }
}
""" % "\n".join(locations))
'''


def publish(*specs):
    must("set -e; umask 022; mkdir -p /root/drill/registry; cd /root/drill/registry; python3 - " + shlex.join(specs), 600, PUBLISH)


def registry():
    must("""docker run -d --name drill-registry --restart unless-stopped --pull=never -p 127.0.0.1:5139:5000 -v /root/drill/registry:/registry:ro \
        --entrypoint nginx "$(docker inspect -f '{{.Image}}' kn-nginx)" -c /registry/nginx.conf -g 'daemon off;'""", 60)
    registry_ready()


def registry_ready():
    if wait(lambda: vm("curl -fsS --max-time 3 http://" + REG + "/v2/", 10)[0] == 0, 45, 1) is None:
        raise SystemExit("waited 45 s for the local registry: " + vm("docker logs --tail 10 drill-registry", 15)[1])


class Container(NamedTuple):
    id: str
    started: str
    image: str
    version: str


def containers():
    out = must("docker container inspect " + " ".join(sorted(STACK)), 30)
    running = {c["Name"][1:]: Container(c["Id"], c["State"]["StartedAt"], c["Image"], c["Config"]["Labels"].get("drill", ""))
               for c in json.loads(out) if c["State"]["Status"] == "running"}
    if running.keys() != STACK:
        raise SystemExit("expected all three containers running, got " + str(running))
    return running


def changed(before, after):
    return {s for s in STACK if before[s].id != after[s].id or before[s].started != after[s].started}


# ---- held restarts ----------------------------------------------------------------------------------------------------
WATCH_ROLE = INSTALL_ROLE + r'''
rm -f ready done
timeout -k 5 1860 ip netns exec away python3 apps.py watch >watch.log 2>&1 &
watcher=$!
trap 'kill "$watcher" 2>/dev/null || true' EXIT
for i in {1..100}; do
    test ! -e ready || break
    kill -0 "$watcher" 2>/dev/null || break
    sleep .2
done
test -e ready || { cat watch.log; echo "no first answer from both pages in 20 s"; exit 1; }
rc=0
KS_HOLD_RESTARTS=1 timeout -k 10 1800 bash role.sh --force || rc=$?
touch done
wait "$watcher" || { cat watch.log; echo "lost a page during the apply"; exit 1; }
trap - EXIT
cat watch.log
exit "$rc"
'''


def held_state():
    out = must(r'''set -e
. /etc/kiwi-server/stack.env
docker network inspect -f '{{.Id}} {{index .Options "com.docker.network.driver.mtu"}}' knet-node
sed -n 's/^name = "\(.*\)"/\1/p' "$STACK_DIR/kn-paste/conf.php"
docker exec kn-paste sed -n 's/^name = "\(.*\)"/\1/p' /srv/cfg/conf.php
cd /etc/kiwi-server
for f in restart-pending pull-pending whole-pending; do
    if test -e "$f"; then echo "$f $(cat "$f" | xargs)"; else echo -; fi
done''', 45).splitlines()
    network, disk, live, restarts, pulls, whole = out
    ident, mtu = network.split()
    return dict(network=ident, mtu=int(mtu), disk=disk, live=live, due=sorted(restarts.split()[1:]), pulls=pulls.split()[1:],
                whole=whole != "-", clear=(restarts == pulls == whole == "-"))


def held_round(folder, title, mtu=1500, cut=False, missing=False, network=False):
    ref = REG + "/portainer:" + title
    script = role(folder, paste=dict(image=OLD_PASTE, title=title), portainer=dict(image=ref), bridge_mtu=mtu)
    before, old = containers(), held_state()
    due = STACK if network else STACK - {"kn-nginx"}
    when = title + (" with a network change" if network else "")
    registry_ready()
    must("! docker image inspect " + ref + " >/dev/null 2>&1")
    if missing:
        must("docker stop drill-registry && ! curl -fsS --max-time 3 http://" + REG + "/v2/", 45)
    must("cd /root/drill && cat > wanted", stdin=json.dumps(dict(pastes=T["pastes"], tags=T["tags"])))
    say(when, "watching both pages during the held apply")
    rc, out = vm(WATCH_ROLE, 1900, script)
    after, state = containers(), held_state()
    target = must("docker image inspect -f '{{.Id}}' " + ref, 30)
    ok = (rc == (76 if missing else 0) and re.search(r"^pages answered [1-9][0-9]* times$", out, re.M)
          and (target == before["kn-portainer"].image) == missing
          and network == (old["mtu"] != mtu) and state["mtu"] == old["mtu"] and old["clear"] and old["live"] == old["disk"] != title
          and state["disk"] == title and state["live"] == old["live"] and state["network"] == old["network"]
          and state["due"] == sorted(due) and state["whole"] == network and before == after
          and state["pulls"] == ([ref] if missing else []) and (not missing or ref + "=network" in out))
    there(when + ", only the expected restarts wait, no restart or missed page", also=ok, more=(old, state, changed(before, after), rc, out[-1300:]))

    def done(cs, st):
        return (st["clear"] and st["disk"] == st["live"] == title
                and cs["kn-portainer"].version == title and cs["kn-portainer"].image != before["kn-portainer"].image
                and (missing or cs["kn-portainer"].image == target)
                and st["mtu"] == mtu and (st["network"] != old["network"]) == network)

    def refused():
        rc, out = vm("kiwi-stack held", 600)
        there(when + ", held explains the missing image and touches nothing",
              also=rc == 1 and "Docker still needs images. Apply again to fetch them" in out and containers() == after and held_state() == state,
              more=(rc, out[-1200:]))

    if missing:
        refused()
    if cut:
        power_cycle()
        after, state = containers(), held_state()
        when += " after the power cut"
        waiting = (state["due"] == sorted(due) and state["whole"] == network and state["disk"] == title
                   and state["pulls"] == ([ref] if missing else [])
                   and (not missing or after["kn-portainer"].image == before["kn-portainer"].image))
        there(when + ", the stack is up and the work survived",
              also=waiting or (not missing and done(after, state)), more=state)
    if missing:
        if cut:
            refused()
        must("docker start drill-registry", 60)
        registry_ready()
        rc, out = vm(INSTALL_ROLE + "bash role.sh --force", 1800, script)
    else:
        rc, out = vm("kiwi-stack held", 900)
    final, last = containers(), held_state()
    expected = due if not state["clear"] else set()
    there(when + (", reapplying with the registry back" if missing else ", kiwi-stack held") + " starts exactly what waited and clears the list",
          also=rc == 0 and changed(after, final) == expected and done(final, last),
          more=(rc, changed(after, final), last, out[-1200:]))


def hold_changes(folder):
    publish(*["portainer:%s:%s" % (v, v) for v in ("direct", "reboot", "bridge", "offline")])
    registry()
    held_round(folder, "direct")
    held_round(folder, "reboot", cut=True)
    held_round(folder, "bridge", 1480, cut=True, network=True)
    held_round(folder, "offline", 1480, cut=True, missing=True)


@step
def held():
    docker_copy("held", hold_changes)


# ---- one image at a time ---------------------------------------------------------------------------------------------
APPS_ON_DOCKER = STACK - {"kn-nginx"}
FILL = r'''set -eu
root=$(docker info --format '{{.DockerRootDir}}')
test -d "$root"
file=$root/.drill-fill
rm -f -- "$file"
read -r used avail < <(df -B1 --output=used,avail "$root" | tail -1)
# df rounds up. Aim halfway between 79 and 80, excluding blocks reserved for root.
n=$(( (used + avail) * 795 / 1000 - used ))
if (( n <= 0 || avail - n < 300000000 )); then
    echo "cannot safely fill $root to 80%: used $used, available $avail"; exit 1
fi
fallocate -l "$n" "$file"
sync -f "$file"
df -B1 --output=pcent "$root" | tail -1
'''

UPDATE = r'''set -e
cd /root/drill
date +%s.%N > since
timeout -k 10 1500 kiwi-stack update
'''
# All three clocks are the guest's. Use the start of each manifest request, including HEAD.
OBSERVE = r'''set -e
. /etc/kiwi-server/stack.env
since=$(cat /root/drill/since)
date -r "$STACK_DIR/kiwi/backup/last-success" +%s%N
docker logs --since "$since" drill-registry
docker events --since "$since" --until "$(date +%s.%N)" --format '{{json .}}'
docker image ls -aq --no-trunc
'''


def observations(out):
    """Registry requests, Docker events and the images still on disk, for just this update."""
    success, *lines = out.splitlines()
    pulls, events, images = {}, [], set()
    for line in lines:
        if line.startswith("{"):
            e = json.loads(line)
            actor = e["Actor"]
            a = actor.get("Attributes") or {}
            name = a.get("com.docker.compose.service") or a.get("name")
            if (name in STACK or e["Type"] == "image") and e["Action"] in (
                    "create", "start", "die", "pause", "unpause", "health_status: unhealthy", "untag", "delete"):
                events.append((e["timeNano"], e["Action"], name, actor["ID"], a.get("drill")))
        elif line.startswith("sha256:"):
            images.add(line)
        else:
            m = re.fullmatch(r"(\d+\.\d{3}) (\d+\.\d{3}) 200 /v2/(paste|portainer)/manifests/\S+", line)
            if m:
                name = "kn-" + m[3]
                start = (int(m[1].replace(".", "")) - int(m[2].replace(".", ""))) * 10**6
                pulls[name] = min(start, pulls.get(name, start))
    return int(success), pulls, events, images


def tight_checks(before, after, seed, version, log, observed):
    success, pulls, events, images = observed

    def times(action, service, cid=None, label=None):
        return [t for t, act, name, ident, v in events if act == action and name == service
                and (cid is None or cid == ident) and (label is None or label == v)]

    starts = {s: times("start", s, label=version) for s in APPS_ON_DOCKER}
    trace = (pulls, starts, success, events, log[-1200:])
    changes = [t for t, act, name, _, _ in events if name in STACK and act in ("die", "create", "start")]
    paused = times("pause", "kn-portainer", before["kn-portainer"].id)
    thawed = times("unpause", "kn-portainer", before["kn-portainer"].id)
    backup_ok = (log.splitlines().count("a backup first") == 1 and len(re.findall(r"^backup: .* stored at ", log, re.M)) == 1
                 and len(paused) == len(thawed) == 1 and changes and paused[0] < thawed[0] < success < min(changes))
    there(version + ", one successful full backup before the first change", also=backup_ok, more=trace)

    serial = False
    if pulls.keys() == APPS_ON_DOCKER and all(len(ts) == 1 for ts in starts.values()):
        first, second = sorted(pulls, key=pulls.get)
        serial = pulls[first] < starts[first][0] < pulls[second] < starts[second][0]
        if version == "good":
            # 80% keeps the immediately previous image. Its predecessor becomes disposable only now.
            spare = seed[first].image
            ref = REG + "/" + first[3:] + ":seed"
            removed = [t for t, act, name, ident, _ in events if act in ("untag", "delete")
                       and (ident in (spare, ref) or name == ref)]
            serial = (serial and spare not in images and before[first].image in images
                      and any(starts[first][0] < t < pulls[second] for t in removed))
        elif first == "kn-portainer":
            restored = times("start", first, after[first].id)
            serial = serial and len(restored) == 1 and restored[0] < pulls[second]
    there(version + ", first app started" + (" and its unused image removed" if version == "good" else " or restored")
          + " before the next pull", also=serial, more=trace)

    ok = (changed(before, after) == APPS_ON_DOCKER and after["kn-paste"].version == version
          and after["kn-paste"].image != before["kn-paste"].image)
    if version == "bad":
        # Neither staying on the old image nor failing to start the candidate counts as going back.
        bad = [(t, cid) for t, act, s, cid, v in events if s == "kn-portainer" and act == "start" and v == "bad"]
        restored = times("start", "kn-portainer", after["kn-portainer"].id)
        ok = (ok and len(bad) == len(restored) == 1 and after["kn-portainer"].image == before["kn-portainer"].image
              and any(bad[0][0] < t < restored[0] for t in times("health_status: unhealthy", "kn-portainer", bad[0][1]))
              and re.search(r"went back: kn-portainer [0-9a-f]+ unhealthy, " + before["kn-portainer"].image[7:19] + " restored", log))
        what = "the unhealthy Portainer went back to its former image and paste runs the new one"
    else:
        ok = ok and after["kn-portainer"].version == version and after["kn-portainer"].image != before["kn-portainer"].image
        what = "both apps run their new images"
    there(what, also=ok, more=(before, after, log[-1000:]))


def next_images(version):
    publish("paste:live:" + version, "portainer:live:" + version, "nginx:live:proxy")
    must("docker restart drill-registry", 60)
    registry_ready()
    percent = must(FILL, 180)
    return there(version + ", Docker's image disk is 80% full", also=percent == "80%", more=percent)


# Give either first candidate a full minute before its first health check. The new Portainer
# image has this interval itself. Paste has a Compose check, which overrides one in the image.
CUT_UPDATE = r'''set -e
. /etc/kiwi-server/stack.env
sed -i '/^  kn-paste:/,/^  kn-portainer:/s/start_period: 20s/start_period: 0s/' "$STACK_DIR/docker-compose.yml"
sync
systemd-run --quiet --unit=drill-update --property=RuntimeMaxSec=1500 /usr/local/bin/kiwi-stack update
end=$((SECONDS + 1200))
while (( SECONDS < end )) && systemctl is-active --quiet drill-update; do
    if state=$(docker inspect -f '{{.Name}} {{index .Config.Labels "drill"}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' kn-paste kn-portainer 2>/dev/null); then
        first=$(awk '/ cut running starting$/ {print $1}' <<<"$state")
        if [[ -n $first ]] && grep -Eq '^/(kn-portainer good|kn-paste bad) running' <<<"$state"; then
            read -r started interval grace < <(docker inspect -f '{{.State.StartedAt}} {{printf "%d %d" .Config.Healthcheck.Interval .Config.Healthcheck.StartPeriod}}' "${first#/}")
            # Leave ample time for the SSH hop and the bounded virsh destroy.
            (( interval == 60000000000 && grace == 0 && $(date +%s) - $(date -d "$started" +%s) < 10 )) || break
            systemctl is-active --quiet drill-update || break
            echo "$state"
            exit 0
        fi
    fi
    sleep .25
done
echo "did not catch the first new container starting within 1200 s before drill-update ended"
journalctl -u drill-update --no-pager -n 25
exit 1
'''


def cut_update():
    must("kiwi-stack update --forget kn-portainer", 120)
    write("tight-power", T.update)
    if not next_images("cut"):
        return
    say("waiting for the first new container to start during kiwi-stack update")
    seen = must(CUT_UPDATE, 1250)
    power_cycle()
    say("at the cut:", seen.replace("\n", ", "))
    rc, out = vm("kiwi-stack verify >/dev/null && kiwi-stack status", 420)
    after = containers()
    running = re.findall(r"^all (.*) running$", out, re.M)
    faults = r"not running|unhealthy|not healthy|still starting|went back:|starts the old image|not well|waits for its backup|failed|warning:|restarting"
    ok = (rc == 0 and running and set(running[-1].split(", ")) == STACK and not re.search(faults, out, re.I)
          and after["kn-nginx"].version == "proxy"
          and after["kn-paste"].version in ("bad", "cut") and after["kn-portainer"].version in ("good", "cut"))
    there("power lost at the first new start, all apps back and kiwi-stack status clean", also=ok, more=(seen, out[-1800:], after))


def tight_updates(folder):
    # Mirror the unchanged proxy too. Compose asks about every image, even on a tight disk.
    publish("paste:seed:seed", "portainer:seed:seed", "paste:live:base", "portainer:live:base", "nginx:live:proxy")
    registry()
    for tag in ("seed", "live"):
        settings = {s: {"image": REG + "/" + s + ":" + tag} for s in ("paste", "portainer")}
        settings["reverse-proxy"] = {"image": REG + "/nginx:live"}
        must(INSTALL_ROLE + "bash role.sh --force", 1800, role(folder, **settings))
        if tag == "seed":
            seed = containers()
    before = containers()
    ids = must("docker image ls -aq --no-trunc").split()
    ready = (all(seed[s].image in ids and seed[s].version == "seed" and before[s].version == "base"
                 for s in APPS_ON_DOCKER) and before["kn-nginx"].version == "proxy")
    if not there("the apps have a previous image apiece for cleanup", also=ready, more=(seed, before)):
        return
    for version in ("good", "bad"):
        write("tight-" + version, T.update)
        if not next_images(version):
            return
        say(version, "waiting for kiwi-stack update on the full disk")
        rc, log = vm(UPDATE, 1550)
        if rc:
            there("kiwi-stack update for %s exited %d" % (version, rc), also=False, more=log[-1500:])
            return
        observed = observations(must(OBSERVE, 90))
        must("kiwi-stack verify", 420)
        after = containers()
        tight_checks(before, after, seed, version, log, observed)
        before = after
    cut_update()


@step
def tight():
    docker_copy("tight", tight_updates)


@step
def ssh():
    must("ufw allow 22/tcp >/dev/null; ufw --force enable >/dev/null; ufw status | head -n 1")
    for n in (1, 2):
        for rt in (OTHER[now()], now()):
            write("ssh-%d-before-%s" % (n, rt))
            change(rt, "over SSH, round %d to %s%s" % (n, rt.capitalize(), ", ufw active" if n == 1 else ""))
            if n == 1:
                rc, out = vm("ufw status | head -n 1")
                check("Status: active" in out, "ufw is still active", out)
        if n == 1:
            must("ufw --force disable >/dev/null")


# ---- the machine agent ------------------------------------------------------------------------------------------------
def ctl(what):
    """What the control node's own code says (Control.asked_by, .engine, .orders: what its page shows)."""
    return json.loads(must("python3 /root/drill/ctl.py " + what).splitlines()[-1])


def answer(**body):
    """A person's answer, posted to the control page as Kiwi does."""
    done = must("curl -sS --cacert /root/drill/ca.pem -H \"Authorization: Bearer $(cat /root/drill/token)\" -H 'Content-Type: application/json' -d %s https://control.home/api/answer"
                % shlex.quote(json.dumps(dict(body, host=HOST))))
    check(set(json.loads(done)) == {"order"}, "the page takes the answer, and it goes as an order to the machine agent", done)


def control_on():
    tree()
    runtime(now())
    push()
    must("umask 077; head -c 24 /dev/urandom | base64 > /root/drill/token; systemctl restart drill-control; for i in $(seq 1 60); do curl -s -o /dev/null --cacert /root/drill/ca.pem https://control.home/ && exit 0; sleep 1; done; exit 1")


def control_off():
    """An apply over SSH from here: the control node's copy of the network would be another one than ours."""
    must("systemctl stop drill-control; true")


def by_agent(what, limit=900):
    """The agent reports, fetches what the control node has now, and applies it: its state once it is through. The log of that apply is kept."""
    n = T.get("applies", 0) + 1
    keep(applies=n)
    began = time.time()

    def through():
        # (as its timer does it once a minute; --wait: the report that starts an apply ends with it)
        vm("systemctl start --wait kiwi-agent.service", 900)
        got = ctl("engine")
        return got and got["state"] in ("current", "failed", "held") and got
    got = None
    while not got and time.time() - began < limit:
        got = through()
    with open(os.path.join(S, "apply-%02d.log" % n), "w") as f:
        f.write(vm("cat /var/lib/kiwi-server/engine/last.log")[1] + "\n")
    say("apply %02d by the machine agent, %s: %s after %d s" % (n, what, got and (got["state"] + (": " + got["said"] if got["said"] else "")), time.time() - began))
    return got or {"state": "nothing"}


def agent_change(rt, how):
    runtime(rt)
    push()
    got = by_agent(how)
    check(got["state"] == "current", "%s: the machine runs what the control node has for it" % how, got)
    whole(rt, how)
    there(how)


@step
def agent():
    control_on()
    got = by_agent("its first pieces")
    check(got["state"] == "current", "the machine agent takes its pieces from the control node", got)
    for n in (1, 2):
        for rt in (OTHER[now()], now()):
            write("agent-%d-before-%s" % (n, rt))
            agent_change(rt, "by the machine agent, round %d to %s" % (n, rt.capitalize()))
    control_off()


# ---- a backup that fails ----------------------------------------------------------------------------------------------
def image(which):
    """The paste app's version: the one before (OLD_PASTE), or the module's own."""
    edit(lambda h: h["node"].__setitem__("paste", {"image": OLD_PASTE} if which == "old" else {}))


def runs(name):
    return must("%s inspect -f '{{.Config.Image}}' %s" % (now(), name))


def options(out):
    """The options that the command's own sentence names for the next apply."""
    m = re.findall(r"kiwi-server apply NETWORK %s((?: --[a-z-]+=[a-z0-9:-]+)+)" % HOST, out)
    return m[-1].split() if m else []


@step
def backup():
    must("systemctl stop drill-backup")
    # a new version alone
    write("before-the-new-version")
    was = runs("kn-paste")
    image("new")
    rc, out = apply()
    check(rc == 0 and "paste stays on the version it runs: the backup before the new one failed" in out and options(out) == ["--without-backup=paste"] and runs("kn-paste") == was,
          "a new version without a backup: the rest is applied, the app stays on its version, and the command names the option", out[-2500:])
    rc, out = apply(*(options(out) or ["--without-backup=paste"]))
    check(rc == 0 and "paste gets its new version without a backup, as asked" in out and runs("kn-paste") != was, "with that option the app gets its new version", out[-2500:])
    there("the new version")
    image("old")
    rc, out = apply()
    check(rc == 0 and options(out) == ["--without-backup=paste"] and runs("kn-paste") != was, "the next change of the version asks again", out[-2500:])
    must("systemctl start drill-backup")
    rc, out = apply()
    check(rc == 0 and not options(out) and runs("kn-paste") == was, "with the backup server back it goes through without a question", out[-2500:])
    there("the version before")
    # with a change of the runtime: it stops, one app after the other
    must("systemctl stop drill-backup")
    for turn in ("the first time", "the next time"):
        rt = OTHER[now()]
        write("no-backup-%s" % rt)
        runtime(rt)
        given = []
        for ask in ("paste", "portainer"):
            rc, out = apply(*given)
            then = options(out)
            check(rc != 0 and "the backup before the new version of %s failed" % ask in out and then == sorted(given + ["--without-backup=" + ask]),
                  "%s, to %s without a backup: the apply stops and asks for %s, and the command names every option of the next one" % (turn, rt.capitalize(), ask), out[-2500:])
            check(now() == OTHER[rt], "the machine still runs on %s" % OTHER[rt].capitalize())
            there("after that question")
            given = then
        rc, out = apply(*given)
        check(rc == 0, "%s, with both answers: the apply goes through" % turn, out[-2500:])
        whole(rt, "without a backup, over SSH, to " + rt.capitalize())
        there("without a backup, over SSH, to " + rt.capitalize())
    # the same by the machine agent: a signed order brings the answer
    control_on()
    got = by_agent("nothing new")
    for turn in ("the first time", "the next time"):
        rt = OTHER[now()]
        write("no-backup-agent-%s" % rt)
        runtime(rt)
        push()
        had = ""
        for ask in ("paste", "portainer"):
            got = by_agent("the question about " + ask)
            asks = ctl("asks") or {"backup": [], "by": "", "had": ""}
            check(got["state"] == "failed" and [b["app"] for b in asks["backup"]] == [ask] and asks["by"] == "agent" and asks["had"] == had,
                  "%s, to %s by the machine agent without a backup: the control node has the question about %s" % (turn, rt.capitalize(), ask), (got, asks))
            check(now() == OTHER[rt], "the machine still runs on %s" % OTHER[rt].capitalize())
            again = by_agent("the next report")
            # (three tries: the backup server can come back. One that had an answer already waits for the next one at once)
            check(again["state"] == "failed" and again["tries"] <= 3 and (not had or again["tries"] == got["tries"]) and (ctl("asks") or {}).get("backup") == asks["backup"],
                  "until a person answers nothing goes on, and the question stays", (got, again))
            there("after that question")
            answer(without_backup=[ask])
            had = ",".join(x for x in (had, "without-backup:" + ask) if x)
        got = by_agent("with both answers")
        check(got["state"] == "current", "%s, with both answers: the machine runs what the control node has for it" % turn, got)
        whole(rt, "without a backup, by the machine agent, to " + rt.capitalize())
        there("without a backup, by the machine agent, to " + rt.capitalize())
    control_off()
    must("systemctl start drill-backup")


# ---- data in both runtimes ------------------------------------------------------------------------------------------
def of(rt, volume="privatebin_data"):
    return "%s/%s/_data" % (VOLUMES[rt], volume)


def paste_files(at):
    """The pastes that lie in a folder, whatever runs on it: their names."""
    return set(re.findall(r"([0-9a-f]{16})\.php", vm("find %s -name '*.php'" % at)[1]))


SIDE = r"(?:Docker|Podman)(?:, which it runs on now)?: /\S+, ([\d.]+ [KMG]?B), last written (\d{4}-\d\d-\d\d \d\d:\d\d) UTC"


@step
def data():
    """Each round: the machine moves, a paste is written, something changes in the volume it left, and it is to move back."""
    for route in sys.argv[2:3] or ("ssh", "agent"):
        if route == "agent":
            control_on()
            by_agent("nothing new")
        for choose in ("now", "other"):         # the data it runs on, then the other runtime's
            here = now()
            there_rt = OTHER[here]
            write("both-%s-%s-1" % (route, choose))
            if route == "ssh":
                change(there_rt, "over SSH to %s, before both have data" % there_rt.capitalize())
            else:
                agent_change(there_rt, "by the machine agent to %s, before both have data" % there_rt.capitalize())
            before = dict(T["pastes"])
            write("both-%s-%s-2" % (route, choose))
            new = set(T["pastes"]) - set(before)
            mark = "changed-%d" % len(T["tags"])
            must("echo changed > %s/%s; sync" % (of(here), mark))         # (what lies in the runtime it left is not what was copied from there any more)
            rt_now, to = there_rt, here
            runtime(to)
            how = "data in both, to %s %s" % (to.capitalize(), "over SSH" if route == "ssh" else "by the machine agent")
            if route == "ssh":
                rc, out = apply()
                lines = [x for x in out.splitlines() if "paste has data in both runtimes." in x]
                m = re.search(r"paste has data in both runtimes\. %s, which it runs on now: /\S+, [\d.]+ [KMG]?B, last written [-\d]+ [\d:]+ UTC\. %s: /\S+, [\d.]+ [KMG]?B, last written [-\d]+ [\d:]+ UTC"
                              % (rt_now.capitalize(), to.capitalize()), "\n".join(lines))
                check(rc != 0 and m and options(out) == ["--data-from=paste:" + rt_now] and "portainer has data" not in out,
                      "%s: the apply stops, the question has the size and the time of both sides, and the command names the option" % how, out[-2500:])
                sides = {k.lower(): (a, b) for k, a, b in re.findall(r"(Docker|Podman)(?:, which it runs on now)?: /\S+, ([\d.]+ [KMG]?B), last written ([-\d]+ [\d:]+) UTC", "\n".join(lines))}
            else:
                push()
                got = by_agent("the question")
                asks = ctl("asks") or {"data": []}
                sides = {k: (v["size"], v["last"]) for d in asks["data"] for k, v in d["sides"].items() if v}
                check(got["state"] == "failed" and [(d["app"], d["now"]) for d in asks["data"]] == [("paste", rt_now)] and set(sides) == {"docker", "podman"},
                      "%s: the control node has the question, with the size and the time of both sides" % how, (got, asks))
            real = {rt: must("find %s -printf '%%T@\\n' | sort -n | tail -n 1 | cut -d. -f1 | xargs -I{} date -u -d @{} '+%%F %%H:%%M'" % of(rt)) for rt in ("docker", "podman")}
            check({k: v[1] for k, v in sides.items()} == real, "%s: the times are those of the newest file on each side" % how, (sides, real))
            say("        " + ", ".join("%s: %s, last written %s" % (k, *v) for k, v in sorted(sides.items())))
            check(now() == rt_now, "the machine still runs on %s" % rt_now.capitalize())
            there("after the question")
            pick = rt_now if choose == "now" else to
            if route == "ssh":
                rc, out = apply("--data-from=paste:" + pick)
                check(rc == 0, "%s, with the data of %s: the apply goes through" % (how, pick.capitalize()), out[-2500:])
            else:
                answer(data_from={"paste": pick})
                got = by_agent("with the data of " + pick.capitalize())
                check(got["state"] == "current", "%s, with the data of %s: the machine runs what the control node has for it" % (how, pick.capitalize()), got)
            whole(to, how)
            if pick == to:          # its data is from before the move: the second paste is not in it, and still lies where it was written
                keep(pastes=before)
            there("%s, with the data of %s" % (how, pick.capitalize()))
            if pick == to:
                check(new <= paste_files(of(rt_now)) and not new & paste_files(of(to)), "the data that was not chosen is still in %s, and not among the app's" % rt_now.capitalize(), (new, of(rt_now)))
            else:
                left = must("ls -d %s/privatebin_data.left-* | tail -n 1" % VOLUMES[to])
                check(mark in vm("ls %s" % left)[1].split(), "the data that was not chosen is still there, in %s" % left)
                check(vm("test -e %s/%s" % (of(to), mark))[0] != 0, "and not among the app's")
    if route != "agent":
        return
    # the agent's question, answered over SSH: the agent is through with it too, and makes the next change
    here = now()
    to = OTHER[here]
    write("answered-over-ssh")
    must("echo changed > %s/changed-%d; sync" % (of(to), len(T["tags"])))
    runtime(to)
    push()
    got = by_agent("the question")
    check(got["state"] == "failed" and (ctl("asks") or {}).get("data"), "the machine agent has the question", got)
    rc, out = apply("--data-from=paste:" + here)
    check(rc == 0, "it is answered over SSH: the apply goes through", out[-2500:])
    whole(to, "answered over SSH")
    got = by_agent("after the answer over SSH")
    check(got["state"] == "current" and not ctl("asks"), "the machine agent is through with it: it runs what the control node has, and nothing is asked", got)
    there("answered over SSH")
    agent_change(here, "by the machine agent, back to %s after the answer over SSH" % here.capitalize())
    control_off()


# ---- pieces that fail after the change --------------------------------------------------------------------------------
@step
def back():
    """The change is made, and a later step of the same role fails (a post script): the machine agent goes back to the pieces before, so the
    runtime changes back too, with the data."""
    control_on()
    by_agent("nothing new")
    old = now()
    rt = OTHER[old]
    write("back")
    edit(lambda h: h.__setitem__("post_script", "false"))
    runtime(rt)
    push()
    got = by_agent("pieces that fail after the change")
    check(got["state"] == "failed" and "the role stopped during" in got["said"], "to %s, and a later step fails: the control node has that error as the reason" % rt.capitalize(), got)
    log = vm("grep -c 'the stack moves from' /var/lib/kiwi-server/engine/last.log")[1]
    check(log == "2", "the runtime was changed and changed back", log)
    whole(old, "after the way back")
    there("after the way back")
    edit(lambda h: h.pop("post_script"))
    push()
    got = by_agent("without that step")
    check(got["state"] == "current", "the machine runs what the control node has for it", got)
    whole(rt, "after the way back, to " + rt.capitalize())
    there("after the way back, to " + rt.capitalize())
    control_off()


# ---- cut off ------------------------------------------------------------------------------------------------------------
BLOB = "docker.io/library/busybox:stable"


def slow(mb):
    """The VM's disk as slow as an old one (MB written a second; 0: as fast as it is): then a copy has a middle."""
    on("%s blkdeviotune %s vda --write-bytes-sec %d --live" % (V, VM, mb * 1000000))


def blob():
    """150 MB beside the pastes, as random as a photo."""
    if not T.get("blob"):
        must("%s exec kn-paste sh -c 'head -c 150000000 /dev/urandom > /srv/data/blob'; sync" % now())
        keep(blob=must("sha256sum < %s/blob" % of(now())).split()[0])


def blob_there(when):
    got = vm("%s exec kn-paste sha256sum /srv/data/blob" % now())[1].split()[:1]
    check(got == [T["blob"]], "%s: the 150 MB beside the pastes are the same" % when, got, stop=True)


def begin():
    """An apply that runs beside the drill, and the moment its machine copies the paste app's volume."""
    n = T.get("applies", 0) + 1
    keep(applies=n)
    path = os.path.join(S, "apply-%02d.log" % n)
    p = subprocess.Popen([KIWI, "apply", FLEET, HOST, "--ssh", "core@" + T["address"]], stdout=open(path, "w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=environ(), start_new_session=True)
    t = wait(lambda: "copying the volume privatebin_data" in open(path).read() or p.poll() is not None, 900, 0.5)
    check(t is not None and p.poll() is None, "apply %02d copies the paste app's volume (after %s s)" % (n, t), open(path).read()[-1500:])
    time.sleep(4)
    return p, path


def half():
    return vm("du -sm %s/kiwi-copy.*/_data %s/kiwi-copy.*/_data 2>/dev/null | paste -sd' '" % (VOLUMES["docker"], VOLUMES["podman"]))[1]


def ssh_of(p):
    """The ssh processes of a command of ours."""
    kids, more = [], [p.pid]
    while more:
        got = subprocess.run(["pgrep", "-P", str(more.pop())], capture_output=True, text=True).stdout.split()
        kids += got
        more += got
    return [int(k) for k in kids]


@step
def cut():
    blob()
    for turn in ("only SSH", "the whole command"):
        rt = OTHER[now()]
        write("cut-%s" % turn.replace(" ", "-"))
        runtime(rt)
        slow(12)
        p, path = begin()
        say("        in the copy: " + half())
        if turn == "only SSH":
            for k in ssh_of(p):
                os.kill(k, signal.SIGKILL)
            slow(0)
            check(p.wait(900) == 0 and "the connection went away" in open(path).read(), "%s cut in the middle of the copy: the command finds the machine again and the apply ends well" % turn, open(path).read()[-2500:])
        else:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            slow(0)
            t = wait(lambda: vm("systemctl list-units --no-legend 'kiwi-apply-*' | grep -c running")[1].splitlines()[:1] == ["0"], 900)
            check(t is not None and now() == rt, "%s cut in the middle of the copy: the machine goes on and ends the change (%s s)" % (turn, t), vm("tail -n 30 /var/log/kiwi-server-role.log")[1])
        there("%s cut" % turn)
        blob_there("%s cut" % turn)
        change(rt, "the next apply")
        blob_there("the next apply")


@step
def power():
    blob()
    for n in (1, 2):
        old = now()
        rt = OTHER[old]
        write("power-%d" % n)
        runtime(rt)
        slow(12)
        p, path = begin()
        say("        in the copy: " + half())
        on("%s destroy %s" % (V, VM))
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        on("%s start %s" % (V, VM))
        t = wait(lambda: vm("true", 15)[0] == 0, 300, 3)
        check(t is not None, "the power goes in the middle of the copy to %s, and the machine is back (%s s)" % (rt.capitalize(), t))
        t = wait(lambda: vm("systemctl is-active kiwi-stack.service")[1] in ("active", "failed"), 300)
        check(now() == old, "it runs on %s, as before" % old.capitalize(), vm("systemctl status kiwi-stack.service")[1])
        there("after the power cut, before another apply")
        blob_there("after the power cut")
        change(rt, "the apply after the power cut")
        blob_there("the apply after the power cut")


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what not in STEPS and what not in ("up", "down", "all"):
        raise SystemExit(__doc__)
    if what in ("up", "all"):
        up()
    if what == "down":
        down()
    for name, f in STEPS.items():
        if what in (name, "all") or (what, name) == ("up", "first"):
            say("==", name)
            f()
    say("%d wrong" % len(fails) + "".join("\n         " + x for x in fails))
    sys.exit(1 if fails else 0)
