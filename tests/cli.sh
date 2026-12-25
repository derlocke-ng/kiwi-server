#!/usr/bin/env bash
# Smoke test of the installed-shape CLI: install into a temp prefix, run it
# from there, render the example fleet with throw-away secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# keep the caller's user site: jinja2 is often a pip --user install
export PYTHONUSERBASE="${PYTHONUSERBASE:-$(python3 -m site --user-base)}"
export HOME="$tmp/home" KIWI_GUI=0
mkdir -p "$HOME/.ssh"
if command -v ssh-keygen >/dev/null; then
    ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/id_ed25519" >/dev/null
else
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+smoke+test+key+000000000000000000000000000 smoke" > "$HOME/.ssh/id_ed25519.pub"
fi
bash install.sh install
ks="$HOME/.local/bin/kiwi-server"
# its bytecode is there: the launcher writes none, and every command would compile the library again
ls "$HOME/.local/lib/kiwi-server/kiwiserver/__pycache__"/cli.*.pyc >/dev/null

"$ks" version | grep -q "^kiwi-server "
"$ks" roles | grep -q 'preset gateway'
"$ks" roles | grep -q node-cloud
"$ks" targets | grep -q debian

mkdir -p "$tmp/fleet/secrets"
cd "$tmp/fleet"
"$ks" init fleet.yaml --example
printf '[Interface]\nPrivateKey = x\nAddress = 10.8.0.25/24\n' > secrets/papaya.home.conf
printf '[Interface]\nPrivateKey = x\nAddress = 10.8.0.6/24\n' > secrets/lime.home.conf
"$ks" validate fleet.yaml
"$ks" render fleet.yaml --toolchain native
"$ks" render fleet.yaml papaya --bare --no-backup --toolchain native -o "$tmp/bare" 2>&1 | grep -q 'bare media'
grep -q 'KS_STACK=0' "$tmp/bare/papaya/papaya.role.sh"
if grep -q '^KS_FILES\[stack/docker-compose.yml\]=' "$tmp/bare/papaya/papaya.role.sh"; then echo "--bare must not embed the stack" >&2; exit 1; fi
"$ks" list fleet.yaml | grep -q '^papaya '
"$ks" list fleet.yaml --porcelain | python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d["hosts"])==4; assert all(not h["errors"] for h in d["hosts"])'
"$ks" logins fleet.yaml papaya --porcelain | python3 -c 'import json,sys; l=json.load(sys.stdin)["hosts"][0]["logins"][0]; assert (l["label"], l["address"], l["user"]) == ("Files (Nextcloud)", "https://cloud.papaya.home", "admin") and l["password"]'
"$ks" logins fleet.yaml sorbet | grep -q 'DNS server (Pi-hole)  *https://pihole.sorbet.home/admin  *-  *[A-Za-z0-9]'
"$ks" script fleet.yaml sorbet --offline 2>/dev/null | bash -n
test -f output/sorbet/sorbet.preseed.cfg
test -f output/sorbet/sorbet.stack/km-vpn-server/start.sh
test -f output/papaya/papaya.bu
test -f output/papaya/papaya.stack/docker-compose.yml
test -f output/papaya/papaya.stack/quadlets/kn-vpn-client.container
test -f output/papaya/papaya.stack/stack.sh && bash -n output/papaya/papaya.stack/stack.sh
bash -c '. output/papaya/papaya.stack/stack.sh; [[ $KS_HOSTNAME == papaya.home && ${#KS_STACK_FILES[@]} -gt 3 && $KS_STACK_RUNTIME == podman ]]'
grep -q "KS_FILES\[kiwi-stack-lib\]" output/papaya/papaya.role.sh
test -f output/papaya/papaya.stack/quadlets/nextcloud-aio-nextcloud.container
test -f secrets/seed
test -f output/lime/lime.stack/kiwi/gw.sh
test -f secrets/ca/kiwiCA.pem
grep -q 'KS_FILES\[ca_cert\]' output/mango/mango.role.sh
grep -q "KS_ROLE_VPN_IP='10.8.0.6'" output/lime/lime.role.sh        # from the WireGuard config's Address
grep -qx '10.8.0.25 cloud.papaya.home' output/lime/lime.stack/kn-pihole/names/kiwi.hosts       # a file Pi-hole reads by itself
grep -q 'set $backend http://nextcloud-aio-apache:11000;' output/papaya/papaya.stack/kn-nginx/nginx.conf
test ! -e output/lime/lime.stack/kn-sftp        # a gateway has no SFTP (nor downloads) since 2.306.2
"$ks" script fleet.yaml papaya --offline 2>/dev/null | head -1 | grep -q '^#!/usr/bin/env bash$'   # nothing but the script on stdout
printf '[Interface]\nPrivateKey = x\nAddress = 10.8.4.2/24\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n' > secrets/router.conf
"$ks" openwrt fleet.yaml --wireguard secrets/router.conf | grep -q "server='/home/10.8.0.1'"
"$ks" openwrt fleet.yaml --via 192.168.1.5 | grep -q "kiwi_route.gateway='192.168.1.5'"
"$ks" ca fleet.yaml | grep -q kiwiCA.pem
"$ks" help | grep -q 'kiwi-server device add'
if "$ks" apply fleet.yaml --ssh core@nowhere 2>"$tmp/err"; then echo "apply --ssh with every host must refuse" >&2; exit 1; fi
grep -q 'exactly one machine' "$tmp/err"
"$ks" modules | grep -q 'vpn-client'
"$ks" roles -v | grep -q 'vpn-server.wg_host'
if command -v shellcheck >/dev/null; then shellcheck -S warning output/*/*.stack/kiwi/gw.sh; fi
if command -v shellcheck >/dev/null; then shellcheck -S warning output/*/*.role.sh; fi
if command -v butane >/dev/null; then butane --strict output/papaya/papaya.bu >/dev/null; fi
# build must refuse politely without the tools, never half-build
if ! "$ks" build fleet.yaml mango --toolchain native 2>"$tmp/err"; then
    grep -qiE 'coreos-installer|not installed|missing' "$tmp/err"
fi
# the starter image takes no fleet file, and refuses one (no tools are run here: it would fetch Fedora CoreOS)
"$ks" help | grep -q 'kiwi-server build --starter'
if "$ks" build fleet.yaml --starter 2>"$tmp/err"; then echo "build --starter with a fleet must refuse" >&2; exit 1; fi
grep -q 'no network in it' "$tmp/err"
if "$ks" build 2>"$tmp/err"; then echo "build without a fleet must refuse" >&2; exit 1; fi
grep -q 'build --starter' "$tmp/err"
if "$ks" build --starter --base "$tmp/none.iso" --output "$tmp/starter.iso" 2>"$tmp/err"; then echo "a missing --base must refuse" >&2; exit 1; fi
grep -q 'no such file' "$tmp/err" && test ! -e "$tmp/starter.iso"
# the GUI half, as kiwi installs it on a desktop (KIWI_GUI=1): desktop entry under
# the app id, the kiwi-icons artwork in hicolor, scalable plus the bitmaps
app=eu.kiwinetwork.KiwiServer
KIWI_GUI=1 bash "$repo/install.sh" install >/dev/null
test -x "$HOME/.local/bin/kiwi-server-gui"
grep -q "^Exec=$HOME/.local/bin/kiwi-server-gui" "$HOME/.local/share/applications/$app.desktop"
grep -q "^Icon=$app$" "$HOME/.local/share/applications/$app.desktop"
test -f "$HOME/.local/share/icons/hicolor/scalable/apps/$app.svg"
for size in 48 64 128 256 512; do test -f "$HOME/.local/share/icons/hicolor/${size}x${size}/apps/$app.png"; done
cmp -s "$repo/data/icons/$app.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/$app.svg"
test ! -e "$HOME/.local/bin/kiwi-desktop"        # Kiwi Agent is an app of its own (kiwi-agent)
bash "$repo/install.sh" uninstall --purge >/dev/null
test ! -e "$HOME/.local/bin/kiwi-desktop"
test ! -e "$HOME/.local/bin/kiwi-server-gui"
test ! -e "$HOME/.local/share/applications/$app.desktop"
test ! -e "$HOME/.local/share/icons/hicolor/scalable/apps/$app.svg"
test ! -e "$HOME/.local/share/icons/hicolor/256x256/apps/$app.png"
test ! -e "$ks"
echo "cli smoke test: ok"
