#!/bin/bash
# Drill: a phone and a shared computer join by their person's login (docs/design/controllers.md, "Joining is logging in"), against the real
# accounts: Kanidm in the version modules/accounts ships, asked and set up with that module's own accounts.sh, in a real browser (Chromium,
# Playwright's image). Everything is made up and on 127.0.0.1 of the machine it runs on: a lab VM with podman (root), about 3 GB of images.
#
#   tests/drills/join-login-kanidm.sh [WORKDIR]      (the checkout is the folder it is run from; pictures in WORKDIR/join-*/shots)
#   ONLY=app …                                       (Kiwi Server alone, a password is enough)
#
# join-login-kanidm.py walks: a password only (waits, a device of hers says yes), Not me, a new password, no role, a wrong id, a
# request from another address, a shared computer's login, then the same with a second factor required (no yes needed), and "Log in on
# another device". join-login-app.py then walks Kiwi Server (GTK) against the same control node, in APP_IMAGE (its packages: app.yml).
set -eu
src=$PWD; D=${1:-/work/join-login-lab}; K=docker.io/kanidm; V=${KANIDM:-1.12.4}; P=${PAGE_IMAGE:-localhost/kiwi-suite:latest}
B=mcr.microsoft.com/playwright/python:v1.55.0-noble
umask 077
mkdir -p -- "$D"; cd -- "$D"; D=$(mktemp -d "$PWD/join-XXXXXXXX"); cd "$D"
mkdir q shots open; run=${D##*/}; run=${run,,}; loop=
end() { [ -z "$loop" ] || kill "$loop" 2>/dev/null || true; podman rm -f -i "$run-kanidm" "$run-page" "$run-walk" "$run-browse" "$run-app" >/dev/null 2>&1; rm -f q/* ./*.pw client.json people.json accounts-*.sh door.sock; }
trap end EXIT
sed "s|^    ||" > server.toml <<'T'
    bindaddress = "0.0.0.0:8443"
    db_path = "/data/kanidm.db"
    tls_chain = "/data/chain.pem"
    tls_key = "/data/key.pem"
    domain = "id.lab.test"
    origin = "https://id.lab.test:18443"
T
podman run --rm -v "$D:/data:z" $K/server:$V /sbin/kanidmd cert-generate -c /data/server.toml >cert.log 2>&1
# (accounts.sh asks for its config at /config/server.toml, and for kanidmd in the PATH)
podman run -d --name "$run-kanidm" --memory 1g -p 127.0.0.1:18443:8443 -v "$D:/data:z" -v "$D:/config:z" $K/server:$V /sbin/kanidmd server -c /data/server.toml >/dev/null
for _ in $(seq 30); do curl -sk https://127.0.0.1:18443/status >/dev/null && break; sleep 1; done
ip=$(podman inspect -f '{{.NetworkSettings.IPAddress}}' "$run-kanidm"); [ -n "$ip" ] || ip=$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-kanidm")
mkdir -p "docker/$run-kanidm/data"
# the module's own script twice: a password is enough, and Require 2FA
podman run --rm --network none -v "$src:/src:ro,z" -v "$D:/lab:z" -e IP="$ip" -e RUN="$run" -e D="$D" -e TOOLS="$K/tools:$V" --entrypoint python3 "$P" -c '
import jinja2, os
t = jinja2.Environment().from_string(open("/src/modules/accounts/accounts.sh.j2").read())
for second in (False, True):
    with open("/lab/accounts-%s.sh" % ("mfa" if second else "any"), "w") as f:
        f.write(t.render(internal=True, runtime="podman", docker_dir=os.environ["D"] + "/docker", container_prefix=os.environ["RUN"], part="kanidm",
                         container_ip=os.environ["IP"], id_host="id.lab.test", tools_image=os.environ["TOOLS"], second_factor=second,
                         password_min_length=10, ldap=False, self_rename=False, brand="Kiwi", signup=False))'
echo any > policy
a() { sh "accounts-$(cat policy).sh" "$@"; }
for p in mira omar kim; do a create $p >"$p.made"; sed 's/.*token=\([^"]*\)".*/\1/' "$p.made" > "$p.reset"; rm "$p.made"; done
for p in mira omar; do a member admins $p on >/dev/null; done
a oauth papaya-control-page "Control page" https://control.lab.test:8443 https://control.lab.test:8443/login/back --pkce --group admins,operators,viewers > oauth.pw
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=control.lab.test -addext subjectAltName=DNS:control.lab.test -keyout page.key -out page.crt 2>/dev/null
hosts=(--network host --add-host id.lab.test:127.0.0.1 --add-host control.lab.test:127.0.0.1)
py=("${hosts[@]}" -v "$src:/src:ro,z" -v "$D:/lab:z" -w /src -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/src/lib:/src/tests)
podman run --rm "${py[@]}" --entrypoint python3 "$P" tests/drills/join-login-kanidm.py people
podman run -d --name "$run-page" --memory 2g "${py[@]}" --entrypoint python3 "$P" tests/drills/join-login-kanidm.py serve >/dev/null
for _ in $(seq 40); do curl -sk -o /dev/null https://127.0.0.1:8443/login && break; sleep 1; done
# what the page and the walk ask of this machine: the accounts' script, the policy, a reset link used for a new password, a device's own calls
while :; do
    for f in q/*.ask; do
        [ -e "$f" ] || continue
        b=${f%.ask}; read -r what rest <"$f"; rm "$f"; rc=0
        case $what in
            accounts) a $rest >"$b.tmp" 2>>loop.log || rc=$? ;;
            policy) echo "$rest" >policy; a list >/dev/null 2>>loop.log || rc=$?; : >"$b.tmp" ;;
            newpw) a reset $rest | sed 's/.*token=\([^"]*\)".*/\1/' >"$rest.reset"; podman run --rm "${py[@]}" --entrypoint python3 "$P" tests/drills/join-login-kanidm.py people "$rest" >"$b.tmp" 2>>loop.log || rc=$? ;;
            device) podman exec "$run-page" python3 tests/drills/join-login-kanidm.py device $rest >"$b.tmp" 2>>loop.log || rc=$? ;;
        esac
        echo "$rc" >"$b.rc"; mv "$b.tmp" "$b.out"
    done; sleep 0.2
done & loop=$!
[ "${ONLY:-}" != app ] && podman run --rm --name "$run-walk" --memory 3g --ipc=host "${py[@]}" "$B" sh -c \
  "pip install -q --break-system-packages --root-user-action=ignore playwright==1.55.0 2>&1 | grep -v notice; python3 tests/drills/join-login-kanidm.py walk" || [ "${ONLY:-}" = app ] || { podman logs "$run-page" 2>&1 | tail -n 20; tail -n 5 loop.log; exit 1; }
A=${APP_IMAGE:-localhost/kiwi-suite:app}
if podman image exists "$A"; then       # Kiwi Server, without a network but the control page's door
    echo mfa > policy
    cat /etc/ssl/certs/ca-certificates.crt page.crt > trust.pem 2>/dev/null || cp page.crt trust.pem
    podman run -d --name "$run-browse" --memory 2g --ipc=host "${py[@]}" "$B" sh -c \
      "pip install -q --break-system-packages --root-user-action=ignore playwright==1.55.0 >/dev/null 2>&1; python3 tests/drills/join-login-kanidm.py browse" >/dev/null
    podman run --rm --name "$run-app" --timeout 600 --memory 3g --network none --privileged --add-host control.lab.test:127.0.0.1 -v "$src:/src:ro,z" -v "$D:/lab:z" \
      -w /src -e CI=true -e KIWI_BOXED=1 -e KIWI_NONET=1 -e KIWI_SHOTS=/lab/shots -e SSL_CERT_FILE=/lab/trust.pem --entrypoint bash "$A" \
      tests/drills/app-preview.sh tests/drills/join-login-app.py 2>&1 | grep -vE 'Gtk-WARNING|dconf|^$' | tail -n 60 | tee app.log
    touch open/end
    grep -q "^join-login-app: all passed" app.log || { podman logs "$run-browse" 2>&1 | tail -n 15; podman logs "$run-page" 2>&1 | tail -n 20; exit 1; }
else echo "Kiwi Server was not walked: $A is not here"; fi
echo "pictures: $D/shots"
