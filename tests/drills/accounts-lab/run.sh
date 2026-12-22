#!/bin/bash
# run.sh [immich] [nextcloud] [immich-upgrade]: signs made-up people in to a real Immich and a real Nextcloud, through a made-up provider that
# says of them whatever the drill wants (provider.js). On a machine with docker that may fetch the images (sh3); everything it
# makes is called kiwilab-* and goes again at the end, except the images. It publishes no port.
#   immich:    the module's own scripts make the admin (a visitor cannot), and who is taken out of admins is none at the next sign-in
#   immich-upgrade: an Immich 3 with photos, a shared album and two people becomes an Immich 4 with PostgreSQL 19 (photos.js);
#              then kiwi-server's erase takes one of them, and Immich's own cleanup their photos (not run by default)
#   nextcloud: who has a person's name has that person's files; a local user's name is refused
# KIWI_MODULES: a checkout of kiwi-modules (its immich scripts are rendered here, in the control image where python3 has no jinja2)
set -u
here=$(cd "$(dirname "$0")" && pwd); LAB=$(mktemp -d); export LAB
IM=${IMMICH_IMAGE:-ghcr.io/immich-app/immich-server:v4}; NC=${NEXTCLOUD_IMAGE:-nextcloud:stable-apache}
PG=${IMMICH_DB_IMAGE:-ghcr.io/immich-app/postgres:19-vectorchord1.5.0-upgrade}
OLD=ghcr.io/immich-app/immich-server:v3 OLD_PG=ghcr.io/immich-app/postgres:14-vectorchord0.4.3-pgvectors0.2.0
gone() { docker rm -fv $(docker ps -aq --filter name=^kiwilab-) >/dev/null 2>&1; docker network rm kiwilab; docker volume rm kiwilab-db kiwilab-photos; rm -rf "$LAB"; } >/dev/null 2>&1
trap gone EXIT
umask 077; cp "$here"/*.js "$LAB"; chmod 755 "$LAB"; chmod 644 "$LAB"/*.js
docker network create --internal kiwilab >/dev/null || exit 1
run() { local n=$1; shift; docker run -d --name "kiwilab-$n" --network kiwilab "$@" >/dev/null || exit 1; }
run oidc -v "$LAB/provider.js:/p.js:ro" --entrypoint node "$IM" /p.js

py() {
    if python3 -c 'import jinja2' 2>/dev/null; then python3 "$@"; return; fi
    docker run --rm -i --network none --user "$(id -u):$(id -g)" -v "$KIWI_MODULES:$KIWI_MODULES:ro" -v "$LAB:$LAB" -e LAB \
        --entrypoint python3 ghcr.io/derlocke-ng/kiwi-server-control:2 "$@"
}

immich_scripts() {
    py - "${KIWI_MODULES:?a checkout of kiwi-modules}" <<'PY' || return 1
import os, shlex, sys
import jinja2
e = jinja2.Environment(keep_trailing_newline=True, trim_blocks=True, lstrip_blocks=True)
e.filters["shquote"] = lambda x: shlex.quote(str(x))
v = dict(hostname="lab", runtime="docker", container_prefix="kiwilab", docker_dir="/opt/kiwilab", accounts_issuer="http://kiwilab-oidc:8080",
         accounts_client="lab", immich_host="immich.lab", admin_email="", admin_password="x")
for f in ("immich-admin.sh", "immich-accounts.sh"):
    t = e.from_string(open(os.path.join(sys.argv[1], "modules/immich", f + ".j2")).read()).render(v)
    open(os.path.join(os.environ["LAB"], f), "w").write(t.replace("/opt/kiwilab/kiwi/", "$LAB/"))
PY
    openssl rand -hex 12 > "$LAB/dbpw"; run immich-redis valkey/valkey:9
    printf 'KIWI_EMAIL=admin@immich.lab\nKIWI_PASSWORD=%s\n' "$(openssl rand -hex 12)" > "$LAB/immich-admin.env"; echo KIWI_SECRET=labsecret > "$LAB/immich-accounts.env"
}
immich_up() { # SERVER DB: on the volumes of the one before, set up by the module's scripts
    local p; p=$(cat "$LAB/dbpw"); docker rm -f kiwilab-immich kiwilab-immich-db >/dev/null 2>&1
    run immich-db --restart unless-stopped --shm-size 128m -v kiwilab-db:/var/lib/postgresql/data -e POSTGRES_PASSWORD="$p" -e POSTGRES_USER=immich -e POSTGRES_DB=immich "$2"
    run immich --restart unless-stopped --memory 2g -v kiwilab-photos:/data -e DB_HOSTNAME=kiwilab-immich-db -e DB_USERNAME=immich -e DB_PASSWORD="$p" -e DB_DATABASE_NAME=immich \
        -e REDIS_HOSTNAME=kiwilab-immich-redis -e IMMICH_MACHINE_LEARNING_ENABLED=false "$1"
    timeout 300 bash "$LAB/immich-admin.sh"; timeout 60 bash "$LAB/immich-accounts.sh"
    # (only here: the provider speaks http)
    docker exec -i kiwilab-immich-db psql -U immich -d immich -qAt -c "update system_metadata set value = jsonb_set(value, '{oauth,allowInsecureRequests}', 'true') where key='system-config'"
    docker restart kiwilab-immich >/dev/null
    for _ in $(seq 60); do docker exec kiwilab-immich node -e 'fetch("http://127.0.0.1:2283/api/server/ping").then(r=>process.exit(r.ok?0:1),()=>process.exit(1))' && break; sleep 1; done
}
immich() { immich_scripts && immich_up "$IM" "$PG" && docker exec -i kiwilab-immich node - < "$LAB/immich.js"; }

immich-upgrade() {
    photos() { sed -n 's/^KIWI_PASSWORD=//p' "$LAB/immich-admin.env" | docker exec -i kiwilab-immich sh -c 'cat > /tmp/pw'; docker exec -i kiwilab-immich node - "$1" < "$LAB/photos.js"; }
    immich_scripts && immich_up "$OLD" "$OLD_PG" && photos fill && photos look || return 1
    immich_up "$IM" "$PG"; photos look; docker exec -i kiwilab-immich node - < "$LAB/immich.js"
    docker exec kiwilab-immich-db psql -U immich -d immich -qAtc "select 'search index: ' || count(*) from pg_indexes where indexname = 'clip_index'"
    # kiwi-server's own erase of the first person (erase.py), and hers of the rest: an admin starts Immich's cleanup
    local db="docker exec kiwilab-immich-db psql -U immich -d immich -qAtc" ref; ref=$($db "select id from \"user\" where email = 'admin@immich.lab'")
    PYTHONPATH="$here/../../../lib" python3 -c 'import sys; from kiwiserver import erase; print(erase.erase_script("immich", {"runtime": "docker", "prefix": "kiwilab"}, "admin", sys.argv[1]))' "$ref" | bash
    $db "update \"user\" set \"isAdmin\" = true where email = 'bea@id.lab'"
    photos cleanup
}

nextcloud() {
    docker run -d --name kiwilab-nc -e SQLITE_DATABASE=nc -e NEXTCLOUD_ADMIN_USER=chief -e NEXTCLOUD_ADMIN_PASSWORD="$(openssl rand -hex 12)" \
        -e NEXTCLOUD_TRUSTED_DOMAINS=kiwilab-nc "$NC" >/dev/null || return 1
    occ() { docker exec -u www-data kiwilab-nc php occ "$@"; }
    for _ in $(seq 90); do occ status 2>/dev/null | grep -q "installed: true" && break; sleep 1; done
    occ app:install user_oidc | tail -1; occ status | grep versionstring         # (the app comes from the Internet, then it is cut off)
    docker network connect kiwilab kiwilab-nc; docker network disconnect bridge kiwilab-nc
    # as modules/cloud/cloud-accounts.sh.j2 does it (debug: the lab speaks http)
    occ config:app:set --value=1 user_oidc allow_multiple_user_backends >/dev/null
    occ config:system:set user_oidc soft_auto_provision --type=boolean --value=false >/dev/null
    occ config:system:set allow_local_remote_servers --type=boolean --value=true >/dev/null
    occ config:system:set debug --type=boolean --value=true >/dev/null
    occ user_oidc:provider accounts --clientid=lab --clientsecret=labsecret --discoveryuri=http://kiwilab-oidc:8080/.well-known/openid-configuration \
        --scope="openid email profile" --mapping-uid=preferred_username --mapping-display-name=name --mapping-email=email --unique-uid=0 \
        --group-provisioning=1 --mapping-groups=kiwi_roles --group-whitelist-regex='/^admin$/' >/dev/null
    signin "Mira (1111) signs in and saves a file" 1111 mira "Mira's own"
    signin "Bob (2222) signs in" 2222 bob ""
    signin "Bob (2222) under the name mira" 2222 mira ""
    signin "Bob (2222) under the local admin's name" 2222 chief ""
}

signin() { # WORDS SUB NAME TEXT: the browser's way (login page, provider, back); then who Nextcloud says one is, and one's file
    docker exec -i kiwilab-oidc node -e 'fetch("http://127.0.0.1:8080/set",{method:"POST",body:process.argv[1]}).then(r=>r.text())' \
        "{\"sub\":\"$2\",\"preferred_username\":\"$3\",\"name\":\"$3\",\"email\":\"$2@id.lab\"}"
    docker exec -i kiwilab-nc bash -s -- "$1" "$4" <<'X'
rm -f /tmp/c; B=http://kiwilab-nc; j() { php -r '$d=json_decode(stream_get_contents(STDIN),true); foreach (explode(".",$argv[1]) as $k) $d=$d[$k] ?? null; echo $d ?? "nobody";' "$1"; }
code=$(curl -s -o /dev/null -w '%{http_code}' -L --max-redirs 8 -c /tmp/c -b /tmp/c $B/index.php/apps/user_oidc/login/1)
id=$(curl -s -b /tmp/c -H 'OCS-APIRequest: true' "$B/ocs/v2.php/cloud/user?format=json" | j ocs.data.id)
T=$(curl -s -b /tmp/c $B/index.php/csrftoken | j token); F=$B/remote.php/dav/files/$id/private.txt
[ -z "$2" ] || curl -s -o /dev/null -b /tmp/c -H "requesttoken: $T" -X PUT --data "$2" "$F"
has=$(curl -s -w ' (%{http_code})' -b /tmp/c -H "requesttoken: $T" "$F" | tail -c 40 | tr '\n' ' ')
echo "$1: HTTP $code, Nextcloud user $id, private.txt: ${has##*>}"
X
}

for what in "${@:-immich nextcloud}"; do for w in $what; do echo "== $w"; case $w in immich|nextcloud|immich-upgrade) "$w" ;; esac; done; done
