#!/usr/bin/env bash
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cat > "$tmp/ssh" <<'SH'
#!/usr/bin/env bash
echo "Permission denied" >&2
exit 255
SH
chmod +x "$tmp/ssh"
export PATH="$tmp:$PATH" LOGS="$tmp/logs" VMHOST=unused.invalid
[ "$(command -v ssh)" = "$tmp/ssh" ]

rc=0
output=$(bash "$here/delete-network-lab.sh" down 2>&1) || rc=$?
printf '%s\n' "$output"
[ "$rc" -ne 0 ]
grep -q 'FAIL the VM host does not answer.*255' <<< "$output"
if grep -qF 'PASS the lab is gone' <<< "$output"; then exit 1; fi
echo "PASS down rejects failed ssh (exit $rc)"
