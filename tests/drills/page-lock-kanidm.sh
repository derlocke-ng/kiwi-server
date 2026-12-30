#!/bin/bash
# Drill: the control page's lock and its logins against the real accounts (Kanidm, the version modules/accounts ships) in a real browser
# (Chromium, Playwright's image). Everything is made up and on 127.0.0.1 of the machine it runs on: a lab VM with podman, about 3 GB of images.
#
#   tests/drills/page-lock-kanidm.sh [WORKDIR]      (the checkout is the folder it is run from)
#
# 1. A throwaway Kanidm: mira and omar with password and TOTP, ava with a password alone, the group admins, the page's client as modules/accounts/accounts.sh makes it.
# 2. The control page of this checkout behind TLS as control.lab.test (the accounts' site: id.lab.test) and control.other.test (another site).
# 3. page-lock-kanidm.py walks: log in, lock, unlock in a tab of its own, prompt=login taken out of the address, Switch user, Back.
# 4. The network requires a second factor: ava's open login and her next one end at the page that asks for it, until she has added one.
# Passed on 30 Dec 2026 with Kanidm 1.12.4 and Chromium 140 (Playwright 1.55).
set -eu
src=$PWD; D=${1:-/work/page-lock-lab}; K=docker.io/kanidm; V=${KANIDM:-1.12.4}; P=${PAGE_IMAGE:-localhost/kiwi-suite:latest}
B=mcr.microsoft.com/playwright/python:v1.55.0-noble
umask 077
mkdir -p -- "$D"
cd -- "$D"
D=$(mktemp -d "$PWD/lock-XXXXXXXX")
cd "$D"
mkdir cli shots ask
run_name=${D##*/}
containers=()
answers=''
end() {
  if [ -n "$answers" ]; then kill "$answers" 2>/dev/null || true; fi
  if (( ${#containers[@]} )); then podman rm -f -i "${containers[@]}" >/dev/null 2>&1; fi
}
trap end EXIT
cat > server.toml <<'T'
bindaddress = "0.0.0.0:8443"
db_path = "/data/kanidm.db"
tls_chain = "/data/chain.pem"
tls_key = "/data/key.pem"
domain = "id.lab.test"
origin = "https://id.lab.test:18443"
T
podman run --rm -v "$D:/data:z" $K/server:$V /sbin/kanidmd cert-generate -c /data/server.toml >cert.log 2>&1
id=$(podman run -d --name "$run_name-kanidm" --memory 1g -p 127.0.0.1:18443:8443 -v "$D:/data:z" $K/server:$V /sbin/kanidmd server -c /data/server.toml)
containers+=("$id")
for _ in $(seq 30); do curl -sk https://127.0.0.1:18443/status >/dev/null && break; sleep 1; done
podman exec "$run_name-kanidm" /sbin/kanidmd recover-account idm_admin -c /data/server.toml 2>&1 | grep -oE 'new_password[^,}]*' | sed 's/new_password[": ]*//; s/"//g' | tr -d ' \n' > admin.pw
k() { podman run --rm --network host --add-host id.lab.test:127.0.0.1 -e KANIDM_URL=https://id.lab.test:18443 -e KANIDM_CA_PATH=/data/ca.pem \
  -e KANIDM_PASSWORD="$(cat admin.pw)" -v "$D/cli:/root:z" -v "$D:/data:ro,z" $K/tools:$V kanidm "$@" -D idm_admin </dev/null; }
k login >/dev/null 2>&1
k group create admins >/dev/null 2>&1
k group account-policy enable idm_all_persons >/dev/null 2>&1 || true
k group account-policy credential-type-minimum idm_all_persons any >/dev/null 2>&1       # (ava's account comes from before the rule)
for p in mira omar ava; do k person create $p "$p Example" >/dev/null 2>&1; k group add-members admins $p >/dev/null 2>&1
  k person credential create-reset-token $p --ttl 3600 2>&1 | grep -oE 'token=[A-Za-z0-9-]+' | head -1 | cut -d= -f2 > $p.reset; done
c=papaya-control-page
k system oauth2 create $c "Control page" https://control.lab.test:8443 >/dev/null 2>&1
for h in lab other; do k system oauth2 add-redirect-url $c https://control.$h.test:8443/login/back >/dev/null 2>&1; done
k system oauth2 update-scope-map $c admins openid email profile groups >/dev/null 2>&1
k system oauth2 prefer-short-username $c >/dev/null 2>&1
printf '{"client": "%s", "secret": "%s", "issuer": "https://id.lab.test:18443/oauth2/openid/%s"}\n' $c \
  "$(k system oauth2 show-basic-secret $c 2>/dev/null | grep -v '^\s*$' | tail -1 | tr -d ' \n')" $c > client.json
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=control.lab.test -keyout page.key -out page.crt 2>/dev/null
hosts=(--network host --add-host id.lab.test:127.0.0.1 --add-host control.lab.test:127.0.0.1 --add-host control.other.test:127.0.0.1)
run=("${hosts[@]}" -v "$src:/src:ro,z" -v "$D:/lab:z" -w /src -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/src/lib:/src/tests)
podman run --rm "${run[@]}" --entrypoint python3 "$P" tests/drills/page-lock-kanidm.py people
while sleep 0.2; do             # what the page and the walk ask the accounts as an admin (ask() in the .py)
  for f in ask/*; do
    case $f in *.said|*.new|"ask/*") continue ;; esac
    [ ! -e "$f.said" ] || continue
    q=${f#ask/}; name=${q#*.}; name=${name%%.*}
    case ${q%%.*} in
      status) k person credential status "$name" > "$f.new" 2>/dev/null || true ;;
      rule) k group account-policy credential-type-minimum idm_all_persons mfa > "$f.new" 2>&1 || true ;;
      reset) k person credential create-reset-token "$name" --ttl 3600 2>&1 | grep -oE 'token=[A-Za-z0-9-]+' | head -1 | cut -d= -f2 > "$f.new" || true ;;
    esac
    mv "$f.new" "$f.said"
  done
done &
answers=$!
id=$(podman run -d --name "$run_name-page" --memory 2g "${run[@]}" --entrypoint python3 "$P" tests/drills/page-lock-kanidm.py serve)
containers+=("$id")
for _ in $(seq 30); do curl -sk -o /dev/null https://127.0.0.1:8443/login && break; sleep 1; done
podman run --rm --name "$run_name-walk" --memory 3g --ipc=host "${run[@]}" "$B" sh -c \
  "pip install -q --break-system-packages --root-user-action=ignore playwright==1.55.0 2>&1 | grep -v notice; python3 tests/drills/page-lock-kanidm.py walk" || { podman logs "$run_name-page" 2>&1 | tail -n 20; exit 1; }
