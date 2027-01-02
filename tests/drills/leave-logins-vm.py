#!/usr/bin/env python3
"""A managed computer that leaves the network (Kiwi Agent's `leave`, docs/machines-reference.md "Unenrol a desktop"), on a virtual machine with
a real Kanidm: Fedora's cloud image, whose serial console is the login screen here. Passwords are typed there.

    leave-logins-vm.py up                     the control page's VM of takeover-vm.py with its name, TLS and Kanidm, and one made-up person
    leave-logins-vm.py pc                     the computer: a local administrator with a password, joined as a managed computer; kept as it is then
    leave-logins-vm.py run [STEP ...]         one PASS or FAIL line per check; every step begins with that computer
    leave-logins-vm.py debian                 the same computer with Debian 13, which has no network logins: leave asks nothing
  joined   the person logs in at the console with the network login, and has sudo
  remove   leave at the console, Yes: the login files are as before the join, the local administrator has sudo, the person cannot log in,
           nothing of Kiwi's runs; the same after a restart. Then it joins again, and leaves with No
  fails    a file that cannot be deleted in the middle of the removal: everything is back, and leave works once that is repaired
  keep     leave, No: the person logs in as before, without a network too; leave once more, Yes
  cut      the power cut at seven points of the removal, and the VM killed in it: the local administrator logs in, and leave ends its work
  noadmin  no local administrator with a password: nothing is removed, and it says so
  on, off  Remove on the page while the computer runs, and while it is off
"""
import html
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time

spec = importlib.util.spec_from_file_location("takeovervm", os.path.join(os.path.dirname(os.path.abspath(__file__)), "takeover-vm.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)
say, check, wait, must, on, home, page, ssh = t.say, t.check, t.wait, t.must, t.on, t.home, t.page, t.ssh
D, V, NET = t.D, t.V, t.NET
PC, AT, DESK = t.LAB + "-pc", NET + ".20", "desk-1"
AGENT, KEPT = "/usr/local/sbin/kiwi-client-agent", "/var/lib/kiwi-client-logins"

# the files that decide who may log in, and what else the agent puts on a computer
LOGIN = "/etc/pam.d /etc/nsswitch.conf /etc/authselect /etc/sudoers /etc/sudoers.d /etc/kanidm /etc/shadow /etc/passwd /etc/group"
ALL = LOGIN + " /etc/polkit-1 /etc/dconf /etc/pki/ca-trust/source/anchors /etc/systemd/system /etc/NetworkManager /etc/fapolicyd /etc/kiwi-client /etc/default/grub.d /usr/local /var/lib/kiwi-client " + KEPT

RELAY = r'''
import os, select, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
while True:
    r = select.select([s, 0], [], [])[0]
    if s in r:
        d = s.recv(4096)
        if not d: break
        os.write(1, d)
    if 0 in r:
        d = os.read(0, 4096)
        if not d: break
        s.sendall(d)
'''


class Console:
    """The computer's serial console: what it shows, and a person's typing."""
    def __init__(self, name):
        self.seen, self.at, self.name, self.p = b"", 0, name, None

    def open(self):
        self.close()
        self.p = subprocess.Popen(["ssh", "-o", "BatchMode=yes", t.VMHOST, "python3 -u -c %s %s/%s.sock" % (shlex.quote(RELAY), D, self.name)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

        def read(p=self.p):
            while d := os.read(p.stdout.fileno(), 4096):
                self.seen += d
        threading.Thread(target=read, daemon=True).start()

    def close(self):
        if self.p and self.p.poll() is None:
            self.p.kill()

    def type(self, text):
        self.at = len(self.seen)
        self.p.stdin.write(text.encode())
        self.p.stdin.flush()

    def text(self):
        return re.sub(rb"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07|\r", b"", self.seen[self.at:]).decode(errors="replace")

    def until(self, pattern, limit=60):
        """What it showed since the last typing, once that is in it; None when it did not come."""
        end = time.time() + limit
        while time.time() < end:
            got = self.text()
            if re.search(pattern, got):
                return got
            time.sleep(0.2)
        return None

    def prompt(self, limit=150):
        """A fresh login prompt."""
        end = time.time() + limit
        while time.time() < end:
            self.type("\n")
            got = self.until(r"login: *$|[$#] $|assword: *$", 6)
            if got and re.search(r"login: *$", got):
                return True
            if got and re.search(r"[$#] $", got):
                self.type("exit\n")
                time.sleep(1)
        return False

    def login(self, who):
        """Whether the login prompt lets this person in with their password."""
        if not self.prompt():
            return None
        self.type(who + "\n")
        if not self.until(r"assword: *$", 30):
            return None
        self.type(secret(who) + "\n")
        got = self.until(r"[$#] $|ncorrect|denied|login: *$|assword: *$", 60)
        return bool(got and re.search(r"[$#] $", got))

    def run(self, cmd, limit=60):
        """(exit code, output) of a command typed there."""
        self.type(cmd + "; echo \"<$?>\"\n")
        got = self.until(r"<\d+>\s", limit) or self.text()
        rc = re.search(r"<(\d+)>\s", got)
        return int(rc.group(1)) if rc else None, got

    def sudo(self, who, cmd="id -un", limit=60):
        """(exit code, output) of a command by sudo, with this person's password where it asks."""
        self.type("sudo -k; sudo -p 'sudo-asks: ' %s; echo \"<$?>\"\n" % cmd)
        got = self.until(r"sudo-asks: $|<\d+>\s", 30) or ""
        if re.search(r"sudo-asks: $", got):
            self.type(secret(who) + "\n")
            got = self.until(r"<\d+>\s|sudo-asks: $", limit) or self.text()
            if re.search(r"sudo-asks: $", got):
                self.type("\x03")
        rc = re.search(r"<(\d+)>\s", got)
        return int(rc.group(1)) if rc else None, got


con = Console(PC)
words = {}


def secret(who):
    """A made-up password, out of the control page's VM and never shown."""
    if who not in words:
        words[who] = must(home("umask 077; [ -s /root/%s.pw ] || openssl rand -hex 10 > /root/%s.pw; cat /root/%s.pw" % (who, who, who)), "a password").strip()
    return words[who]


def pc(cmd, stdin="", timeout=900):
    return ssh(AT, cmd, stdin, timeout)


def up():
    """The control page by its name with the network's own certificate, and Kanidm behind the same web server, as the reverse proxy has them."""
    must(home("export DEBIAN_FRONTEND=noninteractive; command -v nft >/dev/null && command -v nginx >/dev/null || { apt-get update -qq; apt-get install -y -qq --no-install-recommends podman netavark aardvark-dns nftables nginx-light >/dev/null; }"), "its packages")
    names = ["control.feijoa.home", "control.home", "id.feijoa.home", "feijoa.home"]
    on("%s net-update %s-net delete dns-host \"<host ip='%s.2'/>\" --live --config >/dev/null 2>&1" % (V, t.LAB, NET))
    must(on("%s net-update %s-net add dns-host \"<host ip='%s.2'>%s</host>\" --live --config" % (V, t.LAB, NET, "".join("<hostname>%s</hostname>" % n for n in names[:3]))), "its names")
    got = page("api", "POST", "/api/settings", json.dumps({"host": "feijoa", "values": {"node.modules": ["dns", "reverse-proxy", "tang", "control", "accounts"]}, "apply": False}))
    say("      feijoa's apps:", got)
    must(home(r"""set -e; umask 077; cd /root; ip addr show | grep -q %(n)s.3/ || ip addr add %(n)s.3/24 dev "$(ip -o -4 route show default | awk '{print $5; exit}')"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout web.key -out web.csr -subj /CN=control.feijoa.home 2>/dev/null; echo subjectAltName=%(san)s > ext
openssl x509 -req -in web.csr -CA net/secrets/ca/kiwiCA.pem -CAkey net/secrets/ca/kiwiCA.key -CAcreateserial -days 30 -extfile ext -out web.crt 2>/dev/null
cat net/secrets/ca/kiwiCA.pem >> web.crt; cp web.crt web.key /etc/nginx/
cat > /etc/nginx/conf.d/drill.conf <<'T'
ssl_certificate /etc/nginx/web.crt; ssl_certificate_key /etc/nginx/web.key;
proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header X-Forwarded-Proto https;
server { listen 443 ssl; server_name control.feijoa.home control.home; client_max_body_size 50m; location / { proxy_pass http://127.0.0.1:8740; } }
server { listen 443 ssl; server_name id.feijoa.home; location / { proxy_pass https://127.0.0.1:8443; } }
T
rm -f /etc/nginx/sites-enabled/default; systemctl restart nginx""" % {"n": NET, "san": ",".join("DNS:" + n for n in names)}), "the web server")
    must(home(r"""set -e; umask 077; mkdir -p /root/idm/kn-accounts/data; cd /root/idm; D=$PWD; K=docker.io/kanidm; V=1.12.4
podman container exists kn-accounts || {
printf 'bindaddress = "0.0.0.0:8443"\ndb_path = "/config/kanidm.db"\ntls_chain = "/config/chain.pem"\ntls_key = "/config/key.pem"\ndomain = "id.feijoa.home"\norigin = "https://id.feijoa.home"\n' > server.toml
podman run --rm -v "$D:/config" $K/server:$V /sbin/kanidmd cert-generate -c /config/server.toml > cert.log 2>&1
podman run -d --restart=always --name kn-accounts -p 127.0.0.1:8443:8443 -v "$D:/config" $K/server:$V /sbin/kanidmd server -c /config/server.toml >/dev/null; }
systemctl enable -q podman-restart.service
for i in $(seq 60); do curl -sk https://127.0.0.1:8443/status >/dev/null && break; sleep 1; done
python3 - <<'T'
import jinja2
open("/root/idm/accounts.sh", "w").write(jinja2.Environment(undefined=jinja2.StrictUndefined).from_string(open("/root/kiwi/modules/accounts/accounts.sh.j2").read()).render(
    internal=True, runtime="podman", docker_dir="/root/idm", container_prefix="kn", part="accounts", container_ip="127.0.0.1", id_host="id.feijoa.home", hostname="feijoa.home",
    tools_image="docker.io/kanidm/tools:1.12.4", brand="", ldap=False, second_factor=False, self_rename=False, name_page=False, signup=False, password_min_length=10, signup_part="signup"))
T
sh accounts.sh list >/dev/null"""), "Kanidm")
    secret("mira")
    must(home(r"""set -e; umask 077; cd /root/idm; sh accounts.sh create mira "Mira Example" > mira.made || sh accounts.sh reset mira > mira.made; sed 's/.*token=\([^"]*\)".*/\1/' mira.made > mira.token; rm mira.made
python3 - <<'T'
import json, ssl, urllib.request
ctx = ssl.create_default_context(); ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE         # (a throwaway Kanidm on this very machine)
def api(path, body):
    with urllib.request.urlopen(urllib.request.Request("https://127.0.0.1:8443/v1/credential/" + path, json.dumps(body).encode(), {"Content-Type": "application/json", "Host": "id.feijoa.home"}), context=ctx) as r: return json.load(r)
session = api("_exchange_intent", open("/root/idm/mira.token").read().strip())[0]
api("_update", [{"password": open("/root/mira.pw").read().strip()}, session]); api("_commit", session)
T
rm mira.token; sh accounts.sh desktop mira on; sh accounts.sh member admins mira on"""), "mira")
    check(home("curl -sf --cacert /root/net/secrets/ca/kiwiCA.pem --resolve id.feijoa.home:443:127.0.0.1 https://id.feijoa.home/status")[1] == "true", "Kanidm answers by its name, checked against the network's CA")
    check(home("curl -s --cacert /root/net/secrets/ca/kiwiCA.pem --resolve control.feijoa.home:443:127.0.0.1 -o /dev/null -w '%{http_code}' https://control.feijoa.home/api/client/ca")[1] == "200", "the control page answers, checked against the network's CA")


SEED = """#cloud-config
disable_root: false
ssh_pwauth: false
users:
  - {name: root, ssh_authorized_keys: ['%s']}
  - {name: local, groups: [%s], shell: /bin/bash, lock_passwd: false, hashed_passwd: '%s'}
runcmd:
  - touch /etc/cloud/cloud-init.disabled
"""


# what a managed desktop has and the cloud image lacks, as the phoenix image has it: Fedora has no Kanidm package (phoenix-desktop, build/20-packages.sh)
FEDORA = r"""set -e; repo=/etc/yum.repos.d/network:idm.repo; v=$(rpm -E %fedora)
for r in $v $((v - 1)); do curl -fsL --retry 3 -o $repo "https://download.opensuse.org/repositories/network:/idm/Fedora_$r/network:idm.repo" && break; rm -f $repo; done
dnf install -y -q --setopt=install_weak_deps=False openssl polkit fapolicyd kanidm-unixd-clients >/dev/null 2>/root/dnf.log || { tail -n 5 /root/dnf.log; exit 1; }
rm -f $repo; systemctl disable -q --now fapolicyd; systemctl enable -q --now polkit 2>/dev/null || true; command -v kanidm_unixd"""


def machine(image, group):
    secret("local")
    hashed = must(home("openssl passwd -6 -stdin < /root/local.pw"), "its password's hash")
    t.vm(PC, AT, 3072, 2, "12G", SEED % (t.key(), group, hashed), "desk", image)
    con.open()
    must(pc(FEDORA if group == "wheel" else "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; apt-get install -y -qq openssl curl sudo >/dev/null"), "its packages")
    must(pc("cat > /root/before.sh", BEFORE), "before.sh")
    must(pc("bash /root/before.sh /root/before"), "how it is before the join")


# what decides the logins, file by file, and what runs or starts
BEFORE = r"""
rm -rf "$1"; mkdir -p "$1"; cd /
for x in %s; do [ -e "$x" ] || [ -L "$x" ] || continue; find "$x" \( -type f -o -type l \) -printf '%%p %%m %%u:%%g %%l\n'; done | LC_ALL=C sort > "$1/names"
for x in %s; do [ -e "$x" ] || continue; find "$x" -type f -print0 | xargs -0r sha256sum; done | LC_ALL=C sort -k2 > "$1/sums"
{ authselect current --raw; semodule -l | grep -i kiwi; systemctl list-unit-files --state=enabled --no-legend | awk '{print $1}' | LC_ALL=C sort; } > "$1/state" 2>/dev/null
ls -laZ /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/nsswitch.conf /etc/authselect 2>/dev/null | awk '{print $1, $5, $NF}' > "$1/labels"
true
""" % (ALL, ALL)
CHANGED = r"""bash /root/before.sh /root/now; cd /root; python3 - <<'T'
import json
rows = {}
for f in ("names", "sums", "state"):
    a, b = (set(open("/root/%s/%s" % (d, f)).read().splitlines()) for d in ("before", "now"))
    rows[f] = [sorted(a - b), sorted(b - a)]
print(json.dumps(rows))
T"""


def changed():
    """{names, sums, state: [what was there before the join and is gone, what came]}."""
    return json.loads(must(pc(CHANGED), "what changed").splitlines()[-1])


def joined():
    made = page("form", "/devices/computer-add", json.dumps({"back": "add", "name": DESK, "managed": "yes"}))
    say("      added:", {k: made[k] for k in ("status", "to")})
    got = page("post", "/api/client/invite", json.dumps({"name": DESK}))
    command = json.loads(got["body"])["command"].replace("sudo sh", "sh")
    rc, out = pc("bash -s", command)
    if not check(rc == 0, "the join command runs", out):
        raise SystemExit(out[-1500:])
    agent()


def agent():
    """Kiwi Agent's run now, not with its next minute."""
    pc("rm -f /run/kiwi-client-agent.last; systemctl start kiwi-client-agent.service; true")


def computer():
    """Fedora, joined as a managed computer, with the network's logins recorded."""
    machine("kiwi-test/images/fedora-45.qcow2", "wheel")
    must(pc("printf 'LANG=C.UTF-8\n' > /etc/locale.conf; authselect current --raw; getenforce"), "its login profile")
    say("      " + pc(". /etc/os-release; echo $PRETTY_NAME; uname -r; authselect current --raw; getenforce; rpm -q authselect systemd sudo")[1].replace("\n", ", "))
    joined()
    got = wait(lambda: agent() or pc("[ -s %s/active ] && authselect current --raw" % KEPT)[1] == "custom/kanidm", 400, 5)
    check(got, "its network logins are set up, with the record for a later departure", pc("ls -la %s; journalctl -t kiwi-client-agent -o cat -n 20 --no-pager" % KEPT)[1])
    say("      " + pc("journalctl -t kiwi-client-agent -o cat --no-pager | tail -n 12; rpm -q kanidm-unixd-clients")[1].replace("\n", "\n             "))
    mira_in("after the join")
    keep()


def keep():
    """The joined computer as it is now, for the steps after this one."""
    power_off()
    must(on("cd %s && cp --reflink=auto %s.qcow2 joined.qcow2" % (D, PC)), "its copy")
    must(home("cd /root && systemctl stop kiwi-page && rm -rf joined && cp -a net joined && systemctl start kiwi-page"), "the network's copy")
    page_back()


def page_back():
    wait(lambda: home("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8740/login")[1] not in ("", "000"), 60)
    page("login")


def fresh(network=False):
    """The joined computer as it was kept, started; the network's side too where a step changed it."""
    on("%s destroy %s >/dev/null 2>&1" % (V, PC))
    must(on("cd %s && cp --reflink=auto joined.qcow2 %s.qcow2" % (D, PC)), "its copy")
    if network:
        must(home("cd /root && systemctl stop kiwi-page && rm -rf net && cp -a joined net && systemctl start kiwi-page"), "the network's copy")
        page_back()
    power_on()


def power_off():
    pc("systemctl poweroff", timeout=20)
    if wait(lambda: "shut off" in on("%s domstate %s" % (V, PC))[1], 90) is None:
        on("%s destroy %s" % (V, PC))


def power_on():
    t.room()
    must(on("%s start %s" % (V, PC)), "the computer starts")
    time.sleep(1)
    con.open()
    return check(wait(lambda: pc("systemctl is-system-running --wait >/dev/null; true", timeout=60)[0] == 0, 180) is not None, "the computer runs", con.text()[-1500:])


def restart():
    power_off()
    power_on()


# ---- who gets in -----------------------------------------------------------------------------------------------------------------
def local_in(when):
    ok = con.login("local")
    check(ok, "%s: the local administrator logs in at the console" % when, con.text()[-900:])
    rc, out = con.sudo("local")
    check(rc == 0 and "root" in out, "%s: and has sudo" % when, out[-900:])
    con.type("exit\n")
    return ok


def mira_in(when, sudo=True):
    ok = con.login("mira")
    check(ok, "%s: the person logs in at the console with the network login" % when, (con.text()[-900:], pc("journalctl -n 25 --no-pager -o cat -u kanidm-unixd")[1]))
    rc, out = con.run("id -un; id -Gn")
    check(rc == 0 and re.search(r"^mira\b", out, re.M) and "computers" in out, "%s: as mira, in the network's groups" % when, out)
    if sudo:
        rc, out = con.sudo("mira")
        check(rc == 0 and "root" in out, "%s: and has sudo as an admin of the network" % when, out[-900:])
    con.type("exit\n")


def mira_out(when):
    got = con.login("mira")
    check(got is False, "%s: the person cannot log in" % when, (got, con.text()[-900:]))
    rc, out = pc("getent passwd mira; id mira; ls -d /home/mira")
    check("mira:" not in out and "no such user" in out and "/home/mira" in out, "%s: no such account, and the home folder is still there" % when, out)
    rc, out = pc("sudo -n -l -U mira")
    check(rc != 0 and "unknown user" in out, "%s: and no sudo for it" % when, out)


def enrolled(when, want):
    rows = {x["name"]: x for x in page("api", "GET", "/api/desktops")["body"]["clients"]}
    have = pc("[ -s /etc/kiwi-client/conf ] && systemctl is-active kiwi-client-agent.timer")[1] == "active"
    say("      the page has: %s" % {k: v for k, v in rows.get(DESK, {}).items() if k in ("name", "state", "left")})
    check(have == want, "%s: the computer is %s" % (when, "enrolled" if want else "no longer enrolled"), rows.get(DESK))


def gone(when):
    """Nothing of Kiwi's is left that decides a login or runs, and every login file is as before the join."""
    d = changed()
    odd = {k: [[x for x in side if not re.search(r"^\S*\s*(/etc/shadow|/etc/passwd|/etc/group)\b", x)] for side in v] for k, v in d.items()}
    kept = lambda x: re.search(r"/etc/authselect/|/etc/pam\.d/|/etc/nsswitch|/etc/sudoers|/etc/kanidm|kiwi|kanidm", x)     # noqa: E731
    bad = [x for v in odd.values() for side in v for x in side if kept(x)]
    check(not bad, "%s: every login file is as before the join, and no file of Kiwi's is left" % when, "\n         ".join([str(len(bad))] + bad[:25]))
    rest = [x for v in odd.values() for side in v for x in side if x not in bad]
    say("      changed besides: %s" % (rest or "nothing"))
    out = pc("ps -eo args | grep -iE '[k]iwi|[k]anidm' | grep -v '^bash -c'; systemctl list-units --all --no-legend '*kiwi*' '*kanidm*'; systemctl list-unit-files --no-legend '*kiwi*'; systemctl is-enabled kanidm-unixd kanidm-unixd-tasks; ls -d %s %s /etc/kiwi-client 2>/dev/null; semodule -l 2>/dev/null | grep kiwi; true" % (KEPT, AGENT))[1]
    check(not re.search(r"(?m)\brunning\b|\bactive\b|^enabled|^/|kiwi", out), "%s: nothing of Kiwi's runs, starts or stays" % when, out)


def leave(answer, who="local"):
    """`leave` typed at the console by somebody who is logged in there: (exit code, what it said)."""
    con.type("sudo -k; sudo -p 'sudo-asks: ' %s leave; echo \"<$?>\"\n" % AGENT)
    con.until(r"sudo-asks: $", 30)
    con.type(secret(who) + "\n")
    got = con.until(r"Remove network logins and admin rights from this computer\?|<\d+>\s", 120) or con.text()
    if "Remove network logins" in got and answer:
        con.type(answer + "\n")
        more = con.until(r"<\d+>\s", 300) or con.text()
        got += more
    rc = re.search(r"<(\d+)>\s", got)
    say("      leave said: " + " | ".join(x for x in got.splitlines() if x.strip())[:900])
    return int(rc.group(1)) if rc else None, got


STEPS = {}


def step(f):
    STEPS[f.__name__.rstrip("_")] = f
    return f


@step
def joined_():
    """The managed computer as it was kept."""
    fresh()
    mira_in("joined")
    local_in("joined")


@step
def remove():
    """leave, Yes; then a new enrolment, and leave, No."""
    fresh(network=True)
    con.login("local")
    rc, out = leave("yes")
    check("Remove network logins" in out and "home folder for mira will stay" in out, "leave asks first, and names the person's home folder", out)
    check(rc == 0 and "removed network logins and admin rights" in out and "unenrolled" in out, "Yes: it removes them and leaves", out)
    con.type("exit\n")
    for when in ("after Yes", "after a restart"):
        local_in(when)
        mira_out(when)
        gone(when)
        enrolled(when, False)
        if when == "after Yes":
            restart()
    joined()
    check(wait(lambda: agent() or pc("[ -s %s/active ] && authselect current --raw" % KEPT)[1] == "custom/kanidm", 200, 5), "enrolled again: its network logins are set up once more")
    enrolled("enrolled again", True)
    pc("systemctl restart serial-getty@ttyS0")      # (the login program that refused the person above still has the PAM settings from before)
    mira_in("enrolled again")
    con.login("local")
    rc, out = leave("no")
    check(rc == 0 and "stay on this computer" in out and "unenrolled" in out, "No: it leaves, and the logins stay", out)
    con.type("exit\n")
    restart()
    enrolled("after No and a restart", False)
    mira_in("after No and a restart")
    local_in("after No and a restart")


@step
def fails():
    """The removal fails on its way: a file that cannot be deleted."""
    fresh()
    must(pc("chattr +i /etc/kanidm/ca.pem"), "a file that stays")
    con.login("local")
    rc, out = leave("yes")
    check(rc != 0 and "The agent restored network logins and admin rights." in out, "a removal that fails says that everything is back", out)
    con.type("exit\n")
    enrolled("after the failure", True)
    mira_in("after the failure")
    local_in("after the failure")
    restart()
    mira_in("after the failure and a restart")
    local_in("after the failure and a restart")
    must(pc("chattr -i /etc/kanidm/ca.pem"), "the file as before")
    con.login("local")
    rc, out = leave("yes")
    check(rc == 0 and "removed network logins and admin rights" in out, "leave once more: it removes them", out)
    con.type("exit\n")
    local_in("then")
    mira_out("then")
    gone("then")


@step
def keep_():
    """leave, No."""
    fresh()
    con.login("local")
    rc, out = leave("no")
    check(rc == 0 and "stay on this computer" in out and "unenrolled" in out, "No: it leaves, and the logins stay", out)
    con.type("exit\n")
    mira_in("after No")
    must(on("%s domif-setlink %s 52:54:00:62:00:20 down" % (V, PC)), "the cable out")
    on("%s destroy %s; %s start %s" % (V, PC, V, PC))
    time.sleep(1)
    con.open()
    check(pc("true", timeout=20)[0] != 0, "the computer starts without a network")
    ok = con.login("mira")
    check(ok, "without a network: the person logs in with the password it knows", con.text()[-900:])
    rc, out = con.sudo("mira")
    check(rc == 0 and "root" in out, "without a network: and has sudo", out[-900:])
    con.type("exit\n")
    local_in("without a network")
    must(on("%s domif-setlink %s 52:54:00:62:00:20 up" % (V, PC)), "the cable in")
    wait(lambda: pc("true", timeout=20)[0] == 0, 90)
    con.login("local")
    rc, out = leave("yes")
    check(rc == 0 and "removed network logins and admin rights" in out, "leave once more, Yes: it removes them then", out)
    con.type("exit\n")
    local_in("after the second leave")
    mira_out("after the second leave")
    gone("after the second leave")


CUTS = [("its record of what is on is written", "[ -e %s/moving ]" % KEPT), ("the login profile is switched", "[ -e %s/switched ]" % KEPT), ("the sudo rule is gone", "[ ! -e /etc/sudoers.d/kiwi-network ]"),
        ("Kanidm's files are gone", "[ ! -e /etc/kanidm/ca.pem ]"), ("the login profile's folder is gone", "[ ! -d /etc/authselect/custom/kanidm ]"), ("the removal is done", "[ -e %s/removed ]" % KEPT),
        ("the agent's own folders go", "[ ! -d /etc/kiwi-client ]")]


@step
def cut():
    """The power cut in the middle of the removal."""
    for n, (words_, test) in enumerate(CUTS):
        fresh()
        # (at once, without a sync: what was not on the disk yet is lost, as at a power cut)
        must(pc("systemd-run -q --unit=drill-cut bash -c 'until %s; do :; done; echo b > /proc/sysrq-trigger'; sleep 1" % test), "the cut")
        began = time.time()
        rc, out = pc("%s leave --logins remove" % AGENT, timeout=120)
        if not check(rc != 0, "cut %d, %s: the power went in the middle (after %.1f s)" % (n + 1, words_, time.time() - began), out):
            continue
        after_cut("cut %d" % (n + 1))
    fresh()
    p = subprocess.Popen(t.ssh_argv(AT) + ["%s leave --logins remove" % AGENT], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    seen = pc("until [ -e %s/moving ]; do sleep 0.02; done; echo there" % KEPT, timeout=60)[1]
    on("%s destroy %s" % (V, PC))
    p.wait()
    check(seen == "there" and p.returncode != 0, "the VM killed in the middle of the removal", (seen, p.returncode))
    on("%s start %s" % (V, PC))
    after_cut("the VM killed")


def after_cut(when):
    time.sleep(1)
    con.open()
    check(wait(lambda: pc("systemctl is-system-running --wait >/dev/null; true", timeout=60)[0] == 0, 180) is not None, "%s: the computer starts" % when, con.text()[-1500:])
    say("      left: " + pc("ls -A %s; authselect current --raw; ls %s /etc/kiwi-client /etc/sudoers.d /etc/kanidm /etc/authselect/custom; authselect check" % (KEPT, AGENT))[1].replace("\n", " "))
    local_in(when)
    time.sleep(70)              # (the agent's own minute: it must not put the logins back in between)
    con.login("local")
    if pc("[ -x %s ]" % AGENT)[0]:
        say("      no agent is left: leave was through")
    else:
        rc, out = leave("yes")
        check(rc == 0, "%s: leave once more ends its work" % when, out)
    con.type("exit\n")
    local_in(when + ", leave again")
    mira_out(when + ", leave again")
    gone(when + ", leave again")


@step
def noadmin():
    """No local administrator with a password."""
    fresh()
    for words_, cmd in (("its password locked", "passwd -l local"), ("no sudo for it", "passwd -u local; gpasswd -d local wheel")):
        must(pc(cmd), words_)
        rc, out = pc("%s leave --check-logins" % AGENT)
        check(out.startswith("keep") and "could not verify a local administrator with a password" in out, "%s: asked beforehand, it says that the logins stay, and why" % words_, out)
    must(pc("gpasswd -a local wheel; passwd -l local"), "its password locked")
    con.login("mira")
    rc, out = leave("", "mira")
    check("could not verify a local administrator with a password" in out and "Remove network logins" not in out, "leave asks nothing, says why, and removes no login", out)
    con.type("exit\n")
    mira_in("after leave without a local administrator")
    check(pc("authselect current --raw; ls /etc/sudoers.d/kiwi-network")[1].split() == ["custom/kanidm", "/etc/sudoers.d/kiwi-network"], "its login settings are as they were")
    restart()
    mira_in("after a restart")
    must(pc("passwd -u local"), "its password again")
    con.login("local")
    rc, out = leave("yes")
    check(rc == 0 and "removed network logins and admin rights" in out, "with the password again: leave, Yes, removes them", out)
    con.type("exit\n")
    local_in("then")
    mira_out("then")
    gone("then")


def page_remove(running):
    fresh(network=True)
    agent()
    shown = html.unescape(page("get", "/desktops/" + DESK)["body"])
    check("Network logins and admin rights stay on the desktop." in shown, "Remove's question on the page says what stays on the computer", re.findall(r"confirm\([^)]{0,400}", shown))
    if not running:
        power_off()
    got = page("form", "/desktops/%s/remove" % DESK, "{}")
    check(got["status"] == 303 and DESK not in json.dumps(page("api", "GET", "/api/desktops")["body"]), "Remove on the page while it %s" % ("runs" if running else "is off"), got)
    if not running:
        power_on()
    for _ in range(2):
        agent()
        time.sleep(65)
    say("      its agent: " + pc("journalctl -t kiwi-client-agent -o cat --no-pager -n 4")[1].replace("\n", " | "))
    when = "removed on the page while it %s" % ("ran" if running else "was off")
    local_in(when)
    mira_in(when)
    con.login("local")
    rc, out = leave("yes")
    check(rc == 0 and "removed network logins and admin rights" in out and "unenrolled" in out, "%s: leave on the computer asks, and removes the logins" % when, out)
    con.type("exit\n")
    local_in(when + ", then leave")
    mira_out(when + ", then leave")
    gone(when + ", then leave")


@step
def on_():
    """Remove on the page while the computer runs."""
    page_remove(True)


@step
def off():
    """Remove on the page while the computer is off."""
    page_remove(False)


def debian():
    """Debian 13: Kiwi sets up no network logins there, and leave takes what it put there."""
    global DESK
    DESK = "desk-deb"
    machine("kiwi-lab/debian-13.qcow2", "sudo")
    local_in("before the join")
    joined()
    for _ in range(3):
        agent()
        time.sleep(3)
    say("      " + pc("journalctl -t kiwi-client-agent -o cat --no-pager | tail -n 8")[1].replace("\n", "\n             "))
    d = changed()
    check(not [x for v in d.values() for side in v for x in side if re.search(r"/etc/(pam\.d|nsswitch|sudoers|shadow|kanidm)", x)], "a managed Debian: its login files are as before", d)
    local_in("joined")
    con.login("local")
    rc, out = leave("")
    check(rc == 0 and "Remove network logins" not in out and "unenrolled" in out, "leave asks nothing about logins, and leaves", out)
    con.type("exit\n")
    for when in ("after leave", "after a restart"):
        local_in(when)
        gone(when)
        if when == "after leave":
            restart()


def main(argv):
    what = argv[0] if argv else ""
    if what == "up":
        up()
    elif what == "pc":
        t.step_now = "pc"
        computer()
    elif what == "debian":
        t.step_now = "debian"
        debian()
    elif what == "sh":              # (a command on the computer, beside the drill)
        print(pc(argv[1])[1])
    elif what == "run":
        con.open()
        for name in argv[1:] or STEPS:
            t.step_now = name
            say("---- %s: %s" % (name, STEPS[name].__doc__))
            try:
                STEPS[name]()
            except Exception as e:      # noqa: BLE001     (one step that broke off: the ones after it still run)
                check(False, "%s broke off" % name, repr(e))
    else:
        raise SystemExit(__doc__)
    if t.fails:
        raise SystemExit("%d FAILED: %s" % (len(t.fails), "; ".join(t.fails)))


if __name__ == "__main__":
    main(sys.argv[1:])
