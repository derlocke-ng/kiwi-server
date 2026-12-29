#!/bin/sh
# fail2ban on gate.home: the addresses this network's own machines reach the master from (their
# WireGuard endpoints: a home's public address) are never banned. Someone at home who tests, or many
# devices behind that one address, would otherwise lock the whole home out of the public names. Run
# every minute by kn-fail2ban-own.timer; it changes something only when the addresses change.
rt=podman
was=$(cat /run/kiwi-fail2ban-own 2>/dev/null)
machines=" 10.8.0.1 10.8.0.25 10.8.0.6 10.8.0.9 "
now=$($rt exec km-vpn-server wg show wg0 dump 2>/dev/null | awk 'NR > 1 { split($4, a, "/"); e = $3; sub(/:[0-9]+$/, "", e); gsub(/\[|\]/, "", e); print a[1], e }' |
      while read -r mesh ip; do case "$machines" in *" $mesh "*) [ "$ip" != "(none)" ] && echo "$ip" ;; esac; done | sort -u | tr '\n' ' ')
# the nodes it hands visitors on to ask for the list too (port 80, from the mesh only)
list=/home/user/docker/km-nginx/own/list
if [ -d "${list%/*}" ] && [ "$now" != "$(cat "$list" 2>/dev/null)" ]; then
    printf '%s' "$now" > "$list.new" && mv "$list.new" "$list"
fi
# a restarted fail2ban forgets what it was told: its start time is part of what is remembered
now="$now@$($rt inspect -f '{{.State.StartedAt}}' km-fail2ban 2>/dev/null)"
[ "$now" = "$was" ] && exit 0
# one call into the container: every jail, every address, never banned and let out
printf '%s\n' "${now%@*}" | $rt exec -i km-fail2ban sh -c '
    read -r ips
    jails=$(fail2ban-client status | sed -n "s/.*Jail list:[[:space:]]*//p" | tr "," " ")
    [ -n "$jails" ] || exit 1               # (it starts and has none yet: told in a minute, not remembered as told)
    for j in $jails; do
        for ip in $ips; do
            fail2ban-client set "$j" addignoreip "$ip" >/dev/null 2>&1
            fail2ban-client set "$j" unbanip "$ip" >/dev/null 2>&1
        done
    done' && printf '%s' "$now" > /run/kiwi-fail2ban-own
