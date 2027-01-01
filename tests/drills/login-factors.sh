#!/bin/bash
# Drill: what modules/accounts/accounts.sh says of the ways to log in (`login NAME`, `factors sums`), against the real Kanidm it ships.
# Everything is made up and on 127.0.0.1 of the machine it runs on: a lab VM with podman (images as page-lock-kanidm.sh).
#
#   tests/drills/login-factors.sh [WORKDIR]      (the checkout is the folder it is run from)
#
# 1. mira with a passkey called "laptop" (Chromium with a passkey device of its own), omar with password and TOTP, ava with a password.
# 2. Both commands give the same sum for each, twice the same; ava's login is not strong; nothing while a reset link is open.
# 3. By a new link mira's passkey is replaced by another one, also called "laptop": what Kanidm shows of it, and that the sum is new.
set -eu
src=$PWD; D=${1:-/work/login-factors}; K=docker.io/kanidm; V=${KANIDM:-1.12.4}; P=${PAGE_IMAGE:-localhost/kiwi-suite:latest}
B=mcr.microsoft.com/playwright/python:v1.55.0-noble
umask 077; mkdir -p -- "$D"; D=$(mktemp -d "$D/run-XXXXXXXX"); cd "$D"; n=${D##*/}
trap 'podman rm -f -i "$n-kanidm" "$n-walk" >/dev/null 2>&1' EXIT
printf 'bindaddress = "0.0.0.0:8443"\ndb_path = "/config/kanidm.db"\ntls_chain = "/config/chain.pem"\ntls_key = "/config/key.pem"\ndomain = "id.lab.test"\norigin = "https://id.lab.test:8443"\n' > server.toml
podman run --rm -v "$D:/config:z" $K/server:$V /sbin/kanidmd cert-generate -c /config/server.toml > cert.log 2>&1
podman run -d --name "$n-kanidm" --memory 1g -p 127.0.0.1:8443:8443 -v "$D:/config:z" $K/server:$V /sbin/kanidmd server -c /config/server.toml > /dev/null
for _ in $(seq 30); do curl -sk https://127.0.0.1:8443/status > /dev/null && break; sleep 1; done
podman run --rm -v "$src:/src:ro,z" -v "$D:/lab:z" --entrypoint python3 "$P" -c '
import jinja2, sys
open("/lab/accounts.sh", "w").write(jinja2.Environment(undefined=jinja2.StrictUndefined).from_string(open("/src/modules/accounts/accounts.sh.j2").read()).render(
    internal=True, runtime="podman", docker_dir="/lab-host", container_prefix=sys.argv[1], part="kanidm", container_ip="127.0.0.1", id_host="id.lab.test",
    hostname="papaya", tools_image=sys.argv[2], brand="", ldap=False, second_factor=False, self_rename=True, name_page=False, signup=False, password_min_length=10, signup_part="signup"))' "$n" "$K/tools:$V"
sed -i "s#/lab-host#$D/stack#g" accounts.sh; mkdir -p "stack/$n-kanidm/data"
a() { sh "$D/accounts.sh" "$@" 2>> "$D/err.log"; }
said=0; ok() { if [ "$2" = "$3" ]; then echo "ok   $1"; else said=1; echo "FAIL $1: '$2', expected '$3'"; fi; }
of() { python3 -c 'import json, sys; d = json.loads(sys.argv[1]); print(d["sums"].get(sys.argv[2], "none") if "sums" in d else d.get(sys.argv[2], "none"))' "$1" "$2"; }
walk() { podman run --rm --name "$n-walk" --memory 2g --ipc=host --network host --add-host id.lab.test:127.0.0.1 -v "$src:/src:ro,z" -v "$D:/lab:z" "$B" sh -c \
    'pip install -q --break-system-packages --root-user-action=ignore playwright==1.55.0 2>/dev/null; exec python3 /src/tests/drills/login-factors.py "$@"' - "$@"; }
over() { sed -i -E "s/^($1) [0-9]+\$/\\1 $2/" "$D/stack/$n-kanidm/names/links"; }        # its last link ran out then
a list > /dev/null || true                      # (the first call sets Kanidm up)
for p in mira omar ava; do a create $p "$p Example" | sed 's/.*token=\([^"]*\)".*/\1/' > $p.token; a member admins $p on > /dev/null; done
walk passkey "$(cat mira.token)"; walk password "$(cat ava.token)"; walk totp "$(cat omar.token)"
one=$(a login mira); ok "an open link: no sum" "$(of "$one" factors)$(of "$one" strong)" False
for p in mira omar ava; do over $p 1000; done
all=$(a factors sums)
for p in mira omar ava; do
    one=$(a login $p); two=$(a login $p)
    ok "$p: 64 characters" "$(of "$one" factors | tr -d '\n' | wc -c)" 64
    ok "$p: the same twice" "$(of "$one" factors)" "$(of "$two" factors)"
    ok "$p: the same by both commands" "$(of "$all" $p)" "$(of "$one" factors)"
    case $p in ava) s=False ;; *) s=True ;; esac; ok "$p: strong" "$(of "$one" strong)" $s
done
before=$(of "$(a login mira)" factors)
k() { podman run --rm --network host -e KANIDM_URL=https://127.0.0.1:8443 -e KANIDM_SKIP_HOSTNAME_VERIFICATION=true -e KANIDM_ACCEPT_INVALID_CERTS=true -e KANIDM_NAME=idm_admin \
    -e KANIDM_PASSWORD="$(podman exec "$n-kanidm" kanidmd recover-account idm_admin -c /config/server.toml 2>&1 | grep -o 'new_password[^,}]*' | sed 's/new_password[": ]*//; s/"//g' | tr -d ' \n')" \
    --entrypoint sh "$K/tools:$V" -c 'kanidm login >/dev/null 2>&1; kanidm person get mira; echo ---; kanidm person credential status mira' </dev/null 2>/dev/null; }
k > mira.before
a reset mira | sed 's/.*token=\([^"]*\)".*/\1/' > mira.token
walk replace "$(cat mira.token)"
over mira 1000                                  # (as if it had been the same link: what Kanidm itself shows)
k > mira.after
echo "Kanidm's own words about mira, before and after another passkey of the same label:"; diff mira.before mira.after && echo "(no difference)"
grep -E 'passkeys' mira.after || true
over mira 2000; ok "mira: another sum after the link" "$([ "$(of "$(a login mira)" factors)" != "$before" ] && echo yes)" yes
[ $said = 0 ] && echo "PASSED" || { tail -n 5 err.log; exit 1; }
