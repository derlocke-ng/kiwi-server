#!/bin/bash
# ssh-back.sh [IMAGE]: SSH back on port 22 (lib/kiwiserver/sshport.py, _BACK) with a real sshd, sudo and the redirect of port 22 that
# the mesh app makes, in a container without network. Two applies while the redirect is there, one after it is gone, one more, and an
# sshd that refuses the setting. IMAGE needs sshd, sudo, nft, ss and python3 with this repository's requirements.
# (SYS_PTRACE: root on a machine reads the environment of the session above sudo, root in a container only with it. Without it both
# ports stay open, which is the safe side.)
# Run 23 Dec 2026: 15 ok.
if [ "${1:-}" != inside ]; then
    here=$(cd "$(dirname "$0")/../.." && pwd)
    exec podman run --rm --timeout 90 --network none --cap-add NET_ADMIN --cap-add SYS_PTRACE -v "$here:/src:ro,z" --entrypoint bash \
        "${1:-localhost/h-one-lab:latest}" /src/tests/drills/ssh-back.sh inside
fi
for x in sshd nft sudo ssh ss dash; do printf '%s=%s ' $x "$(PATH=$PATH:/usr/sbin command -v $x)"; done; echo
S=$(PATH=$PATH:/usr/sbin command -v sshd) || exit 9
mkdir -p /run/sshd /etc/ssh/sshd_config.d /root/.ssh; chmod 700 /root/.ssh
useradd -m -s /bin/bash admin 2>/dev/null; passwd -d admin >/dev/null 2>&1; usermod -p '*' admin
echo 'admin ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/admin; chmod 440 /etc/sudoers.d/admin
ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519; ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key 2>/dev/null </dev/null
install -d -o admin -m 700 /home/admin/.ssh; install -o admin -m 600 /root/.ssh/id_ed25519.pub /home/admin/.ssh/authorized_keys
printf 'Include /etc/ssh/sshd_config.d/*.conf\nPidFile /run/sshd.pid\nPasswordAuthentication no\n' > /etc/ssh/sshd_config
C=/etc/ssh/sshd_config.d/30-kiwi-port.conf; echo "Port 2222" > $C
mkdir -p /usr/local/sbin /usr/local/bin
printf '#!/bin/sh\ncase "$*" in *is-active*sshd*) exit 0 ;; *is-active*) exit 3 ;; "reload sshd") kill -HUP $(cat /run/sshd.pid); echo reload >> /tmp/reloads ;; esac\n' > /usr/local/sbin/systemctl
chmod 755 /usr/local/sbin/systemctl; cp /usr/local/sbin/systemctl /usr/local/bin/systemctl
ip link set lo up 2>/dev/null
$S -E /tmp/sshd.log || exit 8
# the network's own firewall, and the redirect of port 22 on the VPN address (here: 127.0.0.2) to sshd's own port
nft add table inet kiwi; nft add set inet kiwi ssh_ports '{ type inet_service; }'
nft add table ip r; nft add chain ip r o '{ type nat hook output priority -100; }'; nft add rule ip r o ip daddr 127.0.0.2 tcp dport 22 redirect to :2222
nft list table ip r | grep -c redirect
cat > /tmp/p.py <<'PY'
import sys, subprocess, types, os, time
sys.path.insert(0, "/src/lib"); os.environ["KIWI_SSH_REUSE"] = "0"
from kiwiserver import sshport, remote, util
KH = "/tmp/known"; subprocess.run("for a in 127.0.0.1 127.0.0.2; do printf '%s %s\n' $a \"$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)\"; printf '[%s]:2222 %s\n' $a \"$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)\"; done > "+KH, shell=True)
remote.configure(KH, ["/root/.ssh/id_ed25519"])
h = types.SimpleNamespace(name="node", admin={"ssh_port": 22})
ports = lambda: sorted({l.split()[3].rsplit(":", 1)[1] for l in subprocess.run(["ss", "-Hltn"], capture_output=True, text=True).stdout.splitlines()})
conf = lambda: open(sshport.DROP_IN).read().split("\n") if os.path.exists(sshport.DROP_IN) else None
def login(at, port):
    r = subprocess.run(["ssh", "-p", str(port), "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "-o", "UserKnownHostsFile=" + KH, "admin@" + at, "echo $SSH_CONNECTION"], capture_output=True, text=True)
    return r.stdout.split()[-1:] or r.stderr.strip()[-90:]
bad = 0
def ok(what, got, want):
    global bad; good = got == want; bad += not good
    print("ok  " if good else "FAIL", what, got if good else "%r, not %r" % (got, want), flush=True)
VPN = "admin@127.0.0.2"
ok("before: sshd on", ports(), ["2222"]); ok("22 on the VPN reaches sshd's", login("127.0.0.2", 22), ["2222"])
sshport.ensure(h, VPN); time.sleep(1)
ok("1st apply: sshd on", ports(), ["22", "2222"]); ok("the VPN's 22 still through the redirect", login("127.0.0.2", 22), ["2222"]); ok("the old port", login("127.0.0.2", 2222), ["2222"])
ok("the firewall lets 22 in", "22" in subprocess.run("nft list set inet kiwi ssh_ports", shell=True, capture_output=True, text=True).stdout, True)
sshport.ensure(h, VPN); time.sleep(1)
ok("2nd apply, the redirect still there: both stay", (ports(), conf()), (["22", "2222"], ["Port 22", "Port 2222", ""])); ok("no second reload", open("/tmp/reloads").read().count("reload"), 1)
subprocess.run("nft delete table ip r", shell=True)
ok("the redirect is gone: 22 is sshd's own", login("127.0.0.2", 22), ["22"])
sshport.ensure(h, VPN); time.sleep(1)
ok("3rd apply: 22 only", (ports(), conf()), (["22"], None)); ok("login on 22", login("127.0.0.2", 22), ["22"])
sshport.ensure(h, VPN); ok("4th apply changes nothing", (ports(), conf(), open("/tmp/reloads").read().count("reload")), (["22"], None, 2))
# an sshd that refuses the setting: as it was
open(sshport.DROP_IN, "w").write("Port 2222\n"); subprocess.run("kill -HUP $(cat /run/sshd.pid)", shell=True); time.sleep(1)
subprocess.run("nft add table ip r; nft add chain ip r o '{ type nat hook output priority -100; }'; nft add rule ip r o ip daddr 127.0.0.2 tcp dport 22 redirect to :2222", shell=True)
open("/etc/ssh/sshd_config", "a").write("NoSuchOption yes\n")
try: sshport.ensure(h, VPN); ok("refused", "no error", "an error")
except util.KiwiError as e: ok("refused, said", "sshd refused port 22" in str(e), True)
ok("the file is as it was", conf(), ["Port 2222", ""]); ok("login still", login("127.0.0.2", 22), ["2222"])
print("exit", bad); sys.exit(bool(bad))
PY
python3 -W ignore /tmp/p.py
