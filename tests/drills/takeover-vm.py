#!/usr/bin/env python3
"""Taking over a Debian server whose SSH host key nobody knows (lib/kiwiserver/adopt.py), on virtual machines: a real control page in a VM of
its own, and a Debian 13 server that lets root in with a password. Its SSH server logs every step of a login, so "no password was sent"
is read there.

    takeover-vm.py up                 the network, the control page's VM with a network made on its first run
    takeover-vm.py run [STEP ...]     one PASS or FAIL line per check; each step starts with the server it needs
    takeover-vm.py down               the VMs (leave-logins-vm.py's too), the network and the folder gone

  page      the question comes before any login and names the machine's own key; another key between the question and Continue: refused; then
            the takeover to its end, with its first apply
  cut       the power cut in the middle of the first apply, then the same takeover again: no second machine, no question
  another   another machine at an address that Kiwi knows: said; a wrong password replaces nothing on record; the right one does
  stop      Stop while the takeover's script runs: nothing of it stays in the control page's memory, and the same takeover again runs through
  silent    the server's cable out for 60 s while that script runs: the takeover goes on to its end
  cli       the command line in a network of its own: asks the same, sends nothing for a wrong --fingerprint, runs through with the right one
  reload    three applies while `systemctl daemon-reload` runs every 200 ms (backlog 842)
  allow     Allow on a waiting controller without its fingerprint: 400, fingerprint-missing

VMHOST (default sh3) runs the VMs. KIWI_TAKEOVER_DIR holds the lab's SSH key. Every password is made for the run and stays in files."""
import json
import os
import re
import shlex
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VMHOST, VIRT = os.environ.get("VMHOST", "sh3"), "/mnt/nvme_2tb/share/virt"
LAB, NET = "k2461", "10.87.62"
D, S, V = "%s/%s-lab" % (VIRT, LAB), os.path.expanduser(os.environ.get("KIWI_TAKEOVER_DIR", "~/kiwi-vm/takeover")), "virsh -q -c qemu:///system"
HOME, DEB, AT, DEB_AT = LAB + "-home", LAB + "-deb", NET + ".2", NET + ".10"
NETWORK = ("<network><name>%s-net</name><forward mode='nat'/><bridge name='virbr-%s' stp='off' delay='0'/>"
           "<ip address='%s.1' netmask='255.255.255.0'><dhcp><range start='%s.100' end='%s.150'/></dhcp></ip></network>") % (LAB, LAB, NET, NET, NET)
fails, step_now = [], ""

# ---- in the control page's VM: the page's own forms, as a browser sends them ------------------------------------------------------
PAGE_PY = r'''
import html, json, os, re, secrets, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
URL, KEPT = "http://127.0.0.1:8740", "/root/page.json"
T = json.load(open(KEPT)) if os.path.exists(KEPT) else {}
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None
def ask(path, form=None, body=None, **headers):
    h = dict({"Cookie": T["cookie"]} if T.get("cookie") else {}, **{k.replace("_", "-"): v for k, v in headers.items()})
    data = urllib.parse.urlencode(form, doseq=True).encode() if form is not None else None
    if body is not None: data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
    try:
        with urllib.request.build_opener(Stay).open(urllib.request.Request(URL + path, data=data, headers=h), timeout=120) as r: got = r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        with e: got = e.code, e.read().decode(), e.headers
    new = (got[2].get("set-cookie") or "").split(";")[0]
    if new and not new.endswith("="):
        T["cookie"] = new
        with open(os.open(KEPT, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: json.dump(T, f)
    return got
one = ask
def ask(path, form=None, body=None, **headers):        # (a login that nobody used for a while has ended: the password once more, and the form with its new token)
    got = one(path, form, body, **headers)
    if path not in ("/login", "/setup") and T.get("password") and (got[0] == 401 or (got[2].get("location") or "").startswith(("/login", "/lock"))):
        one("/login", {"password": T["password"]})
        if form and "csrf" in form: form["csrf"] = csrf()
        if "x_kiwi_csrf" in headers: headers["x_kiwi_csrf"] = csrf()
        got = one(path, form, body, **headers)
    return got
def shown(page):          # (the words of a page's own part, without its scripts)
    part = re.sub(r"(?s)<(script|style)\b.*?</\1>", " ", page.partition("<main")[2].partition("</main>")[0])
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", part)))[:6000]
def csrf():
    return re.search(r'name="csrf" value="([0-9a-f]+)"', ask("/machines/add?kind=home&way=debian")[1]).group(1)
what, args = sys.argv[1], sys.argv[2:]
if what == "setup":
    code = re.findall(r"setup code: (\S+)", subprocess.run(["journalctl", "-u", "kiwi-page", "-o", "cat", "--no-pager"], capture_output=True, text=True).stdout)[-1]
    T["password"] = secrets.token_hex(12)
    s, b, h = ask("/setup", {"master_where": "none", "lan_subnet": "@NET@.0/24", "lan_gateway": "@NET@.1", "nodes.0.preset": "minimal", "nodes.0.address": "@NET@.3",
                             "nodes.0.name": "feijoa", "password": T["password"], "again": T["password"], "code": code})
    print(json.dumps({"status": s, "in": bool(T.get("cookie")), "said": "" if T.get("cookie") else re.sub(r"<[^>]+>|\s+", " ", b)[-900:]}))
elif what == "adopt":
    form = dict(json.loads(args[0]), csrf=csrf(), password=open("/root/server.pw").read().strip())
    if len(args) > 1: form["password"] = args[1]
    s, b, h = ask("/machines/adopt", form)
    jid = (h.get("location") or "").partition("/jobs/")[2]
    print(json.dumps({"status": s, "job": jid, "said": "" if jid else re.sub(r"<[^>]+>|\s+", " ", b)[-600:]}))
elif what == "job":
    end = time.time() + int(args[1])
    while True:
        j = json.loads(ask("/api/jobs/" + args[0])[1])
        if j.get("state") not in ("waiting", "running", "queued") or time.time() > end: break
        time.sleep(0.5)
    log = ask("/api/jobs/%s/log" % args[0])[1]
    print(json.dumps({"job": j, "log": log[-3000:], "page": shown(ask("/jobs/" + args[0])[1])}))
elif what == "login":
    s, b, h = ask("/login", {"password": T["password"]}); print(json.dumps({"status": s}))
elif what == "form":
    s, b, h = ask(args[0], dict(json.loads(args[1]), csrf=csrf()))
    print(json.dumps({"status": s, "job": (h.get("location") or "").partition("/jobs/")[2], "to": h.get("location"), "code": (re.findall(r'<pre id="inv">[^<#]*#join=([^<]+)</pre>', b) or [""])[0], "said": "" if s == 303 else re.sub(r"<[^>]+>|\s+", " ", b)[-600:]}))
elif what == "api":                 # METHOD PATH JSON, as a controller of the network (Kiwi Server's way), which joins with an invite the first time
    sys.path.insert(0, "/root/kiwi/lib")
    from kiwiserver import controlsync, store
    api = controlsync.Api(URL)
    if not T.get("key"):
        T["key"], public = store.keygen(bool(api.call("GET", "/api/ca")[1].get("pq")))
        code = re.findall(r'<pre id="inv">[^<#]*#join=([^<]+)</pre>', ask("/controllers/invite", {"csrf": csrf()})[1])[0]
        got = api.call("POST", "/api/join", {"code": code, "name": "drill", "key": public, "client": "kiwi-server"})
        if got[0] != 200: sys.exit("join: %s" % (got,))
        with open(os.open(KEPT, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: json.dump(T, f)
    api.login("drill", T["key"], "/root")
    s, b = api.call(args[0], args[1], json.loads(args[2]) if len(args) > 2 else None); print(json.dumps({"status": s, "body": b}))
elif what == "get":
    s, b, h = ask(args[0]); print(json.dumps({"status": s, "body": b}))
elif what == "post":
    s, b, h = ask(args[0], body=json.loads(args[1]), **({"x_kiwi_csrf": csrf()})); print(json.dumps({"status": s, "body": b}))
'''


def say(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def check(ok, what, more=""):
    say("PASS" if ok else "FAIL", what, "" if ok else "\n         " + str(more)[-2500:])
    with open(S + "/results.jsonl", "a") as f:
        f.write(json.dumps({"step": step_now, "check": what, "ok": bool(ok), "at": time.strftime("%d %b %H:%M:%S"), "more": "" if ok else str(more)[-2500:]}) + "\n")
    if not ok:
        fails.append(what)
    return bool(ok)


def wait(test, limit, every=2):
    began = time.time()
    while True:
        got = test()
        if got:
            return got
        if time.time() - began > limit:
            return None
        time.sleep(every)


def run(argv, stdin="", timeout=900):
    try:
        r = subprocess.run(argv, input=stdin, capture_output=True, text=True, errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "no end within %d s" % timeout
    return r.returncode, (r.stdout + r.stderr).strip()


def on(cmd, stdin="", timeout=900):
    """A command on the VM host."""
    return run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", VMHOST, cmd], stdin, timeout)


def must(got, what):
    if got[0]:
        raise SystemExit("%s: %s" % (what, got[1][-1500:]))
    return got[1]


def ssh_argv(address):
    # (the lab's own look into its VMs, by its own key; the server's host key changes in these steps)
    return ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", "-o", "LogLevel=ERROR",
            "-o", "ProxyCommand=ssh -o BatchMode=yes -W %%h:%%p %s" % VMHOST, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-i", S + "/key", "root@" + address]


def ssh(address, cmd, stdin="", timeout=900):
    return run(ssh_argv(address) + [cmd], stdin, timeout)


def home(cmd, stdin="", timeout=1800):
    return ssh(AT, cmd, stdin, timeout)


def deb(cmd, stdin="", timeout=900):
    return ssh(DEB_AT, cmd, stdin, timeout)


def page(*args, timeout=1800):
    return json.loads(must(home("python3 /root/page.py " + " ".join(shlex.quote(a) for a in args), timeout=timeout), "the page").splitlines()[-1])


def room():
    """Room for a VM on the VM host, waited for up to an hour."""
    def there():
        out = on("awk '/^MemAvailable/ {print int($2/1048576)}' /proc/meminfo; cut -d' ' -f1 /proc/loadavg")[1].split()
        return out if int(out[0]) >= 10 and float(out[1]) < 16 else say("      waiting for room on %s: %s GB, load %s" % (VMHOST, *out))
    got = wait(there, 3600, 60)
    if not got:
        raise SystemExit("no room on " + VMHOST)
    say("      %s: %s GB available, load %s" % (VMHOST, *got))


def vm(name, address, memory, cpus, size, user, hostname, image="kiwi-lab/debian-13.qcow2"):
    """A VM from a system's cloud image (Debian 13) with a fixed address. Its serial console is a socket in the lab's folder."""
    room()
    must(on("mkdir -p %s/seed-%s; umask 077; cat > %s/seed-%s/user-data" % (D, name, D, name), user), "its seed")
    must(on(r"""set -e; cd %(D)s/seed-%(h)s; printf 'instance-id: %(h)s-%(t)d\nlocal-hostname: %(n)s\n' > meta-data
printf 'version: 2\nethernets:\n  lan:\n    match: {macaddress: "52:54:00:62:00:%(x)s"}\n    addresses: [%(a)s/24]\n    routes: [{to: default, via: %(net)s.1}]\n    nameservers: {addresses: [%(net)s.1]}\n' > network-config
rm -f ../%(h)s.iso; xorriso -as mkisofs -quiet -o ../%(h)s.iso -V cidata -J -r user-data meta-data network-config; cd ..
%(V)s destroy %(h)s >/dev/null 2>&1 || true; %(V)s undefine %(h)s --nvram >/dev/null 2>&1 || true; rm -f %(h)s.qcow2
cp %(v)s/%(i)s %(h)s.qcow2; qemu-img resize -q %(h)s.qcow2 %(s)s
virt-install --connect qemu:///system --name %(h)s --memory %(m)d --vcpus %(c)d --cpu host-passthrough --boot uefi --import --osinfo linux2022 --disk path=%(D)s/%(h)s.qcow2 \
 --disk path=%(D)s/%(h)s.iso,device=cdrom --network network=%(l)s-net,model=virtio,mac=52:54:00:62:00:%(x)s --serial unix,path=%(D)s/%(h)s.sock,mode=bind --graphics none --noautoconsole >/dev/null""" % {
        "D": D, "h": name, "t": time.time(), "n": hostname, "a": address, "net": NET, "v": VIRT, "s": size, "m": memory, "c": cpus, "l": LAB, "V": V, "x": address.rsplit(".", 1)[1].zfill(2), "i": image}), "the VM " + name)
    if wait(lambda: ssh(address, "true")[0] == 0, 240) is None:
        raise SystemExit("%s does not answer" % name)
    must(ssh(address, "cloud-init status --wait >/dev/null 2>&1; rm -rf /var/lib/cloud/seed; systemctl is-active ssh || systemctl is-active sshd || systemctl is-active ssh.socket"), "its SSH server")


def key():
    with open(S + "/key.pub") as f:
        return f.read().strip()


def code():
    """This checkout on the control page's VM."""
    tar = subprocess.run("git ls-files -z bin lib modules roles data providers VENDORED container kiwi.manifest | tar -cz --null -T -", shell=True, cwd=ROOT, capture_output=True, check=True).stdout
    r = subprocess.run(ssh_argv(AT) + ["rm -rf /root/kiwi; mkdir /root/kiwi && tar -xz -C /root/kiwi"], input=tar, capture_output=True)
    must((r.returncode, r.stderr.decode()), "this checkout's code")
    must(home("cat > /root/page.py", PAGE_PY.replace("@NET@", NET)), "page.py")


def up():
    os.makedirs(S, mode=0o700, exist_ok=True)
    if not os.path.exists(S + "/key"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "takeover-lab", "-f", S + "/key"], check=True)
    must(on("mkdir -p %s && cat > %s/net.xml && { %s net-info %s-net >/dev/null 2>&1 || { %s net-define %s/net.xml && %s net-start %s-net; }; }" % (D, D, V, LAB, V, D, V, LAB), NETWORK), "the network")
    vm(HOME, AT, 1536, 1, "8G", "#cloud-config\ndisable_root: false\nssh_pwauth: false\nusers:\n  - {name: root, ssh_authorized_keys: ['%s']}\n" % key(), "control")
    must(home("export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y -qq --no-install-recommends age openssh-client openssl curl gawk qrencode git xorriso cpio gzip xz-utils "
              "wireguard-tools python3-yaml python3-jinja2 python3-fastapi python3-uvicorn python3-python-multipart python3-cryptography python3-pil python3-pycryptodome >/dev/null; "
              "python3 -c 'import fastapi, uvicorn, yaml, python_multipart'"), "its packages")
    code()
    must(home(r"""set -e; mkdir -p -m 700 /root/net; rm -rf /root/net/* /root/page.json
printf '[Unit]\nAfter=network-online.target\n[Service]\nEnvironment=KIWI_SERVER_HOME=/root/kiwi PYTHONPATH=/root/kiwi/lib HOME=/root\nWorkingDirectory=/root/net\nExecStart=/usr/bin/python3 -m kiwiserver serve /root/net/fleet.yaml --wait --listen 0.0.0.0:8740\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/kiwi-page.service
systemctl daemon-reload; systemctl enable -q kiwi-page; systemctl restart kiwi-page"""), "the control page")
    wait(lambda: home("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8740/login")[1] not in ("", "000"), 60)
    got = page("setup")
    check(got["in"], "a network made on the page's first run, and its login", got)


# ---- the Debian server ---------------------------------------------------------------------------------------------------------
def server():
    """A Debian 13 server as a provider hands it over: root with a password, an SSH host key of its own. Its SSH server says every step."""
    must(home("umask 077; [ -s /root/server.pw ] || openssl rand -hex 12 > /root/server.pw"), "its password")
    hashed = must(home("openssl passwd -6 -stdin < /root/server.pw"), "its password's hash")
    vm(DEB, DEB_AT, 3072, 2, "12G", "#cloud-config\ndisable_root: false\nssh_pwauth: true\nusers:\n  - name: root\n    lock_passwd: false\n    hashed_passwd: '%s'\n    ssh_authorized_keys: ['%s']\n"
       "write_files:\n  - {path: /etc/ssh/sshd_config.d/00-drill.conf, content: \"PermitRootLogin yes\\nPasswordAuthentication yes\\nLogLevel DEBUG1\\n\"}\n"
       "runcmd:\n  - systemctl restart ssh\n" % (hashed, key()), "server")
    say("      the server: " + " ".join(key_of().values()))


def key_of():
    """{type: fingerprint} of its SSH host keys, read on the machine."""
    rows = must(deb("for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done"), "its keys").splitlines()
    return {r.split()[-1].strip("()"): r.split()[1] for r in rows}


def asked(since):
    """What its SSH server saw of the control page's VM since then: {"came": connections, "tried": logins tried, "password": passwords sent, "in": logins that got in}."""
    log = must(deb("journalctl -o json --output-fields=MESSAGE,_PID --no-pager --since @%d -t sshd -t sshd-session -t sshd-auth" % since), "its log")
    rows = [json.loads(x) for x in log.splitlines() if x.startswith("{")]
    ours = {r["_PID"] for r in rows if re.match(r"Connection from %s port" % re.escape(AT), str(r["MESSAGE"]))}
    rows = [str(r["MESSAGE"]) for r in rows if r["_PID"] in ours]
    return {"came": len(ours), "tried": sum("userauth-request for user" in x for x in rows), "password": sum(" password for " in x for x in rows), "in": sum(x.startswith("Accepted ") for x in rows)}


def now():
    return int(must(deb("date +%s"), "its clock"))


def machines(where="/root/net"):
    return json.loads(must(home("cd " + where + "; python3 -c 'import json, yaml; print(json.dumps({n: str((h.get(\"network\") or {}).get(\"address\")) for n, h in yaml.safe_load(open(\"fleet.yaml\"))[\"hosts\"].items()}))'"), "the network's file"))


def known(where="/root/net"):
    """The SSH host keys on record for the server's address."""
    return sorted(x.split()[2] for x in home("grep -h '^%s ' %s/secrets/known_hosts" % (DEB_AT, where))[1].splitlines() if x.startswith(DEB_AT + " "))


def forget():
    """The address as one that Kiwi never saw (the steps before had a server there)."""
    home("ssh-keygen -R %s -f /root/net/secrets/known_hosts" % DEB_AT)


def adopt(name="", fingerprint="", limit=1500, **more):
    form = dict({"address": DEB_AT, "login": "root", "preset": "minimal", "modules": ["paste"], "parts_shown": "1", "gateway": NET + ".1", "kind": "home", "plain": "yes", "name": name}, **more)
    wrong = form.pop("password", None)
    got = page("adopt", json.dumps(dict(form, **({"fingerprint": fingerprint} if fingerprint else {}))), *([wrong] if wrong else []))
    if not got["job"]:
        return {"job": {"state": "refused", "error": got["said"]}, "log": "", "page": ""}
    return page("job", got["job"], str(limit)) if limit else got


def question(got, keys, why=""):
    """The job ended with the question, and it names the machine's own keys."""
    j = got["job"]
    shown = {x.split()[1].strip("()"): x.split()[0] for x in j.get("fingerprints") or []}
    return j.get("reason") == "host-key-new" and shown == keys and str(j.get("error") or "").startswith(why or "Compare the SSH host key ") and all(x in got["page"] for x in list(keys.values())[:1])


def runs_it(what):
    got = deb("systemctl is-active kn-paste 2>/dev/null; podman ps --format '{{.Names}}'; ls /etc/kiwi-server | head -30")[1]
    return check("kn-paste" in got, what, got)


STEPS = {}


def step(f):
    STEPS[f.__name__] = f
    return f


@step
def page_():
    """The page's question and the whole takeover."""
    clear()
    forget()
    server()
    keys, began = key_of(), now()
    got = adopt("lime")
    saw = asked(began)
    check(question(got, keys), "the question names the machine's own keys, in the job and on its page", (got["job"], keys, got["page"][-600:], got["log"][-800:]))
    check(saw["came"] and not saw["tried"], "before Continue the machine was asked for its key and no login was tried: %s" % saw, saw)
    check(not known(), "nothing is on record for its address", known())
    old = keys["ED25519"]
    must(deb("rm /etc/ssh/ssh_host_*; ssh-keygen -q -A && systemctl restart ssh"), "other host keys")
    keys, began = key_of(), now()
    got = adopt("lime", old)
    saw = asked(began)
    check(keys["ED25519"] != old and question(got, keys, "It shows another key now."), "another key after the question: refused, with the new key to compare", (got["job"], keys))
    check("It shows another key now." in got["page"], "its page says it", got["page"][-900:])
    check(saw["came"] and not saw["tried"] and not known(), "and no login was tried: %s" % saw, (saw, known()))
    began = now()
    got = adopt("lime", keys["ED25519"])
    saw = asked(began)
    check(got["job"].get("state") == "ok", "Continue with the key it shows: the takeover and its first apply run to their end", (got["job"], got["log"]))
    check(saw["password"] >= 1 and saw["in"] >= 2, "now logins are seen, by password and by the network's key: %s" % saw, saw)
    check(len(known()) == 1, "its key is on record", known())
    runs_it("its app runs")
    check([n for n, a in machines().items() if a.startswith(DEB_AT + "/")] == ["lime"], "one machine at that address", machines())


@step
def cut():
    """The power cut in the middle of the first apply."""
    server()
    keys = key_of()
    name = "plum"
    clear()
    first = adopt(name)
    check(first["job"].get("reason") == "host-key-new", "the question comes", first["job"])
    got = adopt(name, keys["ED25519"], limit=0)
    seen = wait(lambda: deb("ls /run/kiwi-apply* /run/kiwi-server/ 2>/dev/null | grep -q kiwi-apply && podman images -q 2>/dev/null | grep -q .", timeout=20)[0] == 0, 900, 1)
    on("%s destroy %s" % (V, DEB))
    check(seen, "the power cut in the middle of the first apply")
    time.sleep(5)
    on("%s start %s" % (V, DEB))
    j = page("job", got["job"], "900")
    check(j["job"].get("state") == "failed", "the job ends as failed: %s" % j["job"].get("error"), (j["job"], j["log"]))
    if wait(lambda: deb("true")[0] == 0, 240) is None:
        return check(False, "the server starts again")
    began = now()
    got = adopt(name)
    check(got["job"].get("state") == "ok", "the same takeover again, without a fingerprint: no question, and it runs to its end", (got["job"], got["log"]))
    check(asked(began)["in"] >= 1, "it logged in", asked(began))
    check([n for n, a in machines().items() if a.startswith(DEB_AT + "/")] == [name], "no second machine", machines())
    runs_it("its app runs")


def remove(name):
    """Remove on the page."""
    got = page("job", page("form", "/run", json.dumps({"action": "remove", "host": name}))["job"], "300")
    check(got["job"].get("state") == "ok" and name not in machines(), "%s is removed on the page" % name, (got["job"], got["log"]))


def clear():
    """No machine of the page's network has the server's address."""
    for n in [n for n, a in machines().items() if a.startswith(DEB_AT + "/")]:
        remove(n)


@step
def reload():
    """Applies beside systemctl daemon-reload."""
    name = next(n for n, a in machines().items() if a.startswith(DEB_AT + "/"))
    must(deb("systemd-run -q --unit=drill-reload bash -c 'while :; do systemctl daemon-reload; echo >> /run/drill-reloads; sleep 0.2; done'"), "the reloads")
    for n in range(3):
        before = int(deb("wc -l < /run/drill-reloads")[1])
        got = page("job", page("form", "/run", json.dumps({"action": "apply", "host": name}))["job"], "900")
        after = int(deb("wc -l < /run/drill-reloads")[1])
        check(got["job"].get("state") == "ok" and after - before > 5, "apply %d beside %d reloads ends with its own result" % (n + 1, after - before), (got["job"], got["log"]))
    deb("systemctl stop drill-reload")


@step
def another():
    """Another machine at an address that Kiwi knows: the first one was lost in the middle of its takeover."""
    clear()
    check(not known(), "a machine that was removed leaves no SSH host key on record for its address", known())
    server()
    got = adopt("quince", key_of()["ED25519"], limit=0)
    check(wait(known, 120, 1), "the first one's key is on record once it let the control page in")
    on("%s destroy %s" % (V, DEB))
    page("job", got["job"], "900")
    before = known()
    check(len(before) == 1, "and stays there after that takeover failed", before)
    server()
    keys, began = key_of(), now()
    got = adopt("quince")
    saw = asked(began)
    check(question(got, keys, "Kiwi knew another key at this address."), "the question says that Kiwi knew another key", (got["job"], keys, got["log"]))
    check("Kiwi knew another key at this address." in got["page"], "its page says it", got["page"][-900:])
    check(not saw["password"] and not saw["in"] and known() == before, "no password was sent, and the record is as before: %s" % saw, (saw, known()))
    began = now()
    got = adopt("quince", keys["ED25519"], password="not-this-one")
    check(got["job"].get("state") == "failed" and got["job"].get("reason") != "host-key-new" and known() == before, "the right key and a wrong password: refused, the record is as before: %s" % got["job"].get("error"), (got["job"], known(), before))
    got = adopt("quince", keys["ED25519"])
    after = known()
    check(got["job"].get("state") == "ok", "the right key and the right password: the takeover runs to its end", (got["job"], got["log"]))
    check(len(after) == 1 and after != before, "the record is replaced by the key it showed", (before, after))
    runs_it("its app runs")


def script_runs(name):
    """A takeover under way whose script runs on the server now: its job."""
    clear()
    forget()
    server()
    got = adopt(name, key_of()["ED25519"], limit=0)
    check(wait(lambda: deb("pgrep -f /tmp/kiwi-adopt/adopt.sh")[0] == 0, 120, 0.3), "the takeover's script runs on the server")
    return got["job"]


MEMORY = "ls -d /dev/shm/kiwi-adopt-* ${XDG_RUNTIME_DIR:-/run/user/0}/kiwi-adopt-* 2>/dev/null; true"


@step
def stop():
    """Stop while the takeover's script runs."""
    jid = script_runs("medlar")
    before = home(MEMORY)[1]
    check("kiwi-adopt-" in before and home("cat /dev/shm/kiwi-adopt-*/pw | cmp -s - <(tr -d '\\n' < /root/server.pw); echo $?")[1] == "0", "while it runs its folder is in memory, with the login password", before)
    got = page("post", "/api/jobs/%s/stop" % jid, "{}")
    j = page("job", jid, "60")
    check(got["status"] == 200 and j["job"].get("state") == "stopped", "Stop ends it", (got, j["job"], j["log"]))
    left = home(MEMORY)[1]
    check(not left, "after Stop no folder of it is left in memory", left)
    got = adopt("medlar")
    check(got["job"].get("state") == "ok", "the same takeover again runs to its end", (got["job"], got["log"]))
    check(not home(MEMORY)[1], "and leaves none in memory either", home(MEMORY)[1])
    runs_it("its app runs")


@step
def silent():
    """The server silent for 60 s while the takeover's script runs."""
    jid = script_runs("medlar")
    must(on("%s domif-setlink %s 52:54:00:62:00:10 down" % (V, DEB)), "the cable out")
    time.sleep(60)
    state = page("job", jid, "0")["job"].get("state")
    must(on("%s domif-setlink %s 52:54:00:62:00:10 up" % (V, DEB)), "the cable in")
    check(state == "running", "after 60 s without the server the job still runs", state)
    say("      the script after the silence: " + (wait(lambda: deb("pgrep -f /tmp/kiwi-adopt/adopt.sh >/dev/null && echo runs || echo is through", timeout=20)[1], 60) or "?"))
    got = page("job", jid, "1500")
    check(got["job"].get("state") == "ok", "the takeover goes on to its end", (got["job"], got["log"]))
    runs_it("its app runs")


ASKED_PY = r"""
import os, pty, re, select, sys, time
answer, argv, out, said = sys.argv[1], sys.argv[2:], b"", 0
pid, fd = pty.fork()
if not pid: os.execvp(argv[0], argv)
end = time.time() + 1200
while time.time() < end:
    try:
        if not select.select([fd], [], [], 1)[0]: continue
        out += os.read(fd, 4096)
    except OSError: break
    if said == 0 and b"Continue? [y/N]" in out: os.write(fd, answer.encode() + b"\n"); said = 1
    if said == 1 and re.search(rb"password: *$", out): os.write(fd, open("/root/server.pw", "rb").read().strip() + b"\n"); said = 2
print(out.decode(errors="replace")[:600], "...", out.decode(errors="replace")[-2500:])
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
"""


@step
def cli():
    """The command line, in a network of its own on that computer."""
    kiwi = "cd /root/net2 && PYTHONPATH=/root/kiwi/lib KIWI_SERVER_HOME=/root/kiwi "
    fleet = "/root/net2/fleet.yaml"
    must(home("rm -rf /root/net2; mkdir -p -m 700 /root/net2; cat > /root/answers.json", json.dumps({
        "domain": "home", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": "none", "lan_subnet": NET + ".0/24", "lan_gateway": NET + ".1",
        "nodes": [{"name": "feijoa", "preset": "minimal", "address": NET + ".3", "target": "coreos"}]})), "the answers")
    must(home(kiwi + "python3 -m kiwiserver init %s --answers /root/answers.json --no-store" % fleet), "the network")
    must(home("cat > /root/asked.py", ASKED_PY), "asked.py")
    server()
    keys = key_of()
    add = kiwi + "python3 -m kiwiserver add %s node fig --take-over root@%s --password-stdin --accept-plain-disk --preset minimal --modules paste --gateway %s.1%%s < /root/server.pw" % (fleet, DEB_AT, NET)
    began = now()
    rc, out = home(add % "")
    saw = asked(began)
    check(rc != 0 and "run this again with --fingerprint %s" % keys["ED25519"] in out, "without a fingerprint: it names the machine's own key and what to run", out)
    check(saw["came"] and not saw["tried"], "and no login was tried: %s" % saw, saw)
    began = now()
    rc, out = home(add % (" --fingerprint SHA256:" + "A" * 43))
    saw = asked(began)
    check(rc != 0 and "It shows another key now." in out and keys["ED25519"] in out, "a wrong --fingerprint: refused, with the key it shows", out)
    check(saw["came"] and not saw["tried"] and not known("/root/net2"), "and no login was tried: %s" % saw, (saw, known("/root/net2")))
    take = "python3 -m kiwiserver adopt %s fig --as root@%s" % (fleet, DEB_AT)
    began = now()
    rc, out = home(kiwi + "python3 /root/asked.py n " + take)
    saw = asked(began)
    check(rc != 0 and "SSH host key " + keys["ED25519"] in out and "was not confirmed" in out and not saw["tried"], "at a terminal it asks, and No sends nothing: %s" % saw, (out, saw))
    rc, out = home(add % (" --fingerprint " + keys["ED25519"]))
    check(rc == 0, "the right --fingerprint runs through", out)
    runs_it("its app runs")
    check([n for n, a in machines("/root/net2").items() if a.startswith(DEB_AT + "/")] == ["fig"] and len(known("/root/net2")) == 1, "one machine at that address, its key on record", (machines("/root/net2"), known("/root/net2")))
    home("rm -f /root/net2/secrets/known_hosts")
    server()
    keys = key_of()
    rc, out = home(kiwi + "python3 /root/asked.py y " + take)
    check(rc == 0 and "SSH host key " + keys["ED25519"] in out, "at a terminal, Yes and the password typed there: it runs through", out)
    runs_it("its app runs")


ALLOW_PY = r"""
import json, re, subprocess, sys
sys.path.insert(0, "/root/kiwi/lib")
from kiwiserver import controlsync, store
def page(*a): return json.loads(subprocess.run([sys.executable, "/root/page.py", *a], capture_output=True, text=True, check=True).stdout.splitlines()[-1])
def sh(cmd): subprocess.run(["bash", "-c", cmd], check=True)
api = controlsync.Api("http://127.0.0.1:8740")
def joins(name):
    made = page("form", "/controllers/invite", json.dumps({}))
    code = made["code"]
    key, public = store.keygen(bool(api.call("GET", "/api/ca")[1].get("pq")))
    return [key, store.fingerprint(public), *api.call("POST", "/api/join", {"code": code, "name": name, "key": public, "client": "kiwi-app"})]
def waits(on):          # (KIWI_JOIN_APPROVAL, with a start of the page, whose store then opens with the login)
    sh("d=/etc/systemd/system/kiwi-page.service.d; rm -rf $d; [ -z '%s' ] || { mkdir $d; printf '[Service]\\nEnvironment=KIWI_JOIN_APPROVAL=1\\n' > $d/a.conf; }; systemctl daemon-reload; systemctl restart kiwi-page;"
       "for i in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:8740/login && break; sleep 0.5; done" % on)
    page("login")
n = str(int(__import__("time").time()) % 100000)
waits("")
laptop, tablet = "laptop-" + n, "tablet-" + n
key, _fp, *got = joins(laptop)
print(json.dumps({"laptop": got}))
waits("yes")
_k, fp, *got = joins(tablet)
print(json.dumps({"tablet": got, "fp": fp, "name": tablet}))
api.login(laptop, key, "/root")
other = fp[:-1] + ("3" if fp[-1] != "3" else "4")
for how, body in (("waiting", None), ("none", {"allow": True}), ("empty", {"allow": True, "fingerprint": ""}), ("other", {"allow": True, "fingerprint": other}), ("still", None),
                  ("right", {"allow": True, "fingerprint": fp}), ("then", None)):
    print(json.dumps({how: api.call("GET", "/api/controllers/waiting") if body is None else api.call("POST", "/api/controllers/waiting/" + tablet, body)}))
waits("")
"""


@step
def allow():
    """Allow on a waiting controller, by one that is in (KIWI_JOIN_APPROVAL: one with an invite waits for a yes as one that joins by its person's login)."""
    rc, out = home("cat > /root/allow.py && python3 /root/allow.py", ALLOW_PY)
    got = {}
    for ln in out.splitlines():
        if ln.startswith("{"):
            got.update(json.loads(ln))
    if not check(rc == 0 and "then" in got, "a controller that is in, and one that waits", out):
        return
    name, fp = got["name"], got["fp"]
    say("      ", got["tablet"])
    rows = got["waiting"][1]["waiting"]
    check([(r["name"], r["fingerprint"]) for r in rows] == [(name, fp)], "the waiting one is shown with its fingerprint", rows)
    for how in ("none", "empty"):
        check(got[how][0] == 400 and got[how][1].get("reason") == "fingerprint-missing" and fp in got[how][1]["error"], "Allow with %s fingerprint: 400, fingerprint-missing" % ("no" if how == "none" else "an empty"), got[how])
    check(got["other"][0] == 400 and "asks with another key now" in got["other"][1]["error"], "Allow with another fingerprint: refused", got["other"])
    check([r["name"] for r in got["still"][1]["waiting"]] == [name], "it still waits", got["still"])
    check(got["right"] == [200, {"name": name, "allowed": True}] and not got["then"][1]["waiting"], "Allow with its fingerprint lets it in", (got["right"], got["then"]))


def down():
    on("for d in %s %s %s-pc; do %s destroy $d >/dev/null 2>&1; %s undefine $d --nvram >/dev/null 2>&1; done; %s net-destroy %s-net; %s net-undefine %s-net; %s pool-destroy %s-lab; %s pool-undefine %s-lab; rm -rf %s"
       % (HOME, DEB, LAB, V, V, V, LAB, V, LAB, V, LAB, V, LAB, D))
    left = on("%s list --all --name | grep %s; %s net-list --all --name | grep %s; %s pool-list --all --name | grep %s; ls -d %s 2>/dev/null; true" % (V, LAB, V, LAB, V, LAB, D))[1].strip()
    check(not left, "nothing of the lab is left on %s" % VMHOST, left)


def main(argv):
    global step_now
    what = argv[0] if argv else ""
    if what in ("up", "down", "code", "server"):
        globals()[what]()
    elif what == "home":                # (a command in the control page's VM, or on the server, beside the drill)
        print(home(argv[1])[1])
    elif what == "deb":
        print(deb(argv[1])[1])
    elif what == "run":
        steps = {k.rstrip("_"): f for k, f in STEPS.items()}
        for name in argv[1:] or steps:
            step_now = name
            say("---- %s: %s" % (name, steps[name].__doc__))
            try:
                steps[name]()
            except Exception as e:      # noqa: BLE001     (one step that broke off: the ones after it still run)
                check(False, "%s broke off" % name, repr(e))
    else:
        raise SystemExit(__doc__)
    if fails:
        raise SystemExit("%d FAILED: %s" % (len(fails), "; ".join(fails)))


if __name__ == "__main__":
    main(sys.argv[1:])
