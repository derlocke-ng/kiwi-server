#!/bin/bash
# Lab proof of the host certificate in the pieces (docs/design/engine.md): this checkout's control image on ctl, the SSH CA the network
# was made with, then every machine's sshd shows a certificate for its own key, put there by its agent, without an apply.
#   tests/drills/host-cert-lab.sh      (passed 9 Dec 2026: all six machines, CoreOS and Armbian among them, within 2 minutes)
top=$(cd "$(dirname "$0")/../.." && pwd)
lab() { bash "$top/tests/drills/engine-lab.sh" "$@"; }
say() { printf '\n=== %s %s\n' "$(date +%H:%M:%S)" "$*"; }
say "unlock"; lab kiwi secrets unlock /run/user/1000/kiwi-lab/fleet.yaml --identity /run/user/1000/kiwi-lab/recovery.key </dev/null 2>&1 | tail -1
say "image"; lab image 2>&1 | tail -2
say "restart control"; lab on 10.79.0.20 'sudo systemctl restart kn-control; sleep 20; systemctl is-active kn-control' </dev/null 2>&1 | tail -1
say "login"; lab login 2>&1 | tail -1
say "SSH CA on the page"; lab walk "$top/tests/drills/walks/sshca.py" 2>&1 | tail -3
for i in $(seq 1 30); do
  n=0; out=""
  for a in 192.168.122.250 192.168.122.251 10.79.0.20 10.79.0.21 10.79.0.22 10.79.0.23; do
    r=$(timeout 40 bash "$top/tests/drills/engine-lab.sh" on $a 'k=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d" " -f2); ssh-keygen -Lf /etc/ssh/ssh_host_ed25519_key-cert.pub 2>/dev/null | grep -q "ED25519-CERT $k$" && sudo test -f /etc/ssh/sshd_config.d/40-kiwi-ca.conf && echo yes || echo no' </dev/null 2>&1 | tail -1)
    out="$out $a:$r"; [ "$r" = yes ] && n=$((n + 1))
  done
  say "round $i:$out"
  [ $n = 6 ] && break
  sleep 30
done
say "deb2's certificate"; lab on 10.79.0.21 'ssh-keygen -Lf /etc/ssh/ssh_host_ed25519_key-cert.pub | sed -n "2,12p"; sudo journalctl -t kiwi-agent --since -20min --no-pager | grep -i "certificate" | tail -3' </dev/null 2>&1 | tail -14
say "ssh with the network's CA"; lab on 10.79.0.21 'sudo sshd -T 2>/dev/null | grep -i "hostcertificate\|trustedusercakeys"' </dev/null 2>&1 | tail -3
say "done"
