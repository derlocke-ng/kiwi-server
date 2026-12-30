#!/bin/bash
# kiwi-server makes wg0.conf from the network's data. A changed wg0.conf (a new peer, one gone, a new address) is
# loaded into the running interface (wg syncconf): nobody is dropped and nothing restarts. wg0's PostUp runs start.sh.
#
# A machine that gets a new WireGuard key (kiwi-server rotate NETWORK machine-key) stands in wg0.conf twice meanwhile: the
# peer with the key it has, and one with its next key ("# Next = OLD NEW ADDRESS/32" above it), which has no address there.
# WireGuard gives an address to one peer only, so it goes to the one of the two that sent something last: the key the machine
# has works until its first handshake with the next one, and works again when it goes back. /run/kiwi-next says who has it
#
# A peer that was cut off (kiwi-server device cut: somebody leaves) stands in wg0.conf until it is out of the network's data.
# cut-keys beside wg0.conf names it, a line "ID KEY" with the ID of the comment above its [Peer]: it is not loaded, at a start
# or with a change. The same key added again has another ID and works
#
# kiwi-server puts a changed wg0.conf here when a device or machine joins or leaves (wgplain.push) and sends USR1: it is loaded at
# once, not after the pause. /run/kiwi-wg0.loaded holds the SHA-256 of the wg0.conf wg0 has: kiwi-server waits for it, and answers
# a join only once each master has the key
set -u
conf=/etc/wireguard/wg0.conf
cut=/etc/wireguard/cut-keys
ready=/dev/shm/kiwi-wg0/wg0.conf        # (holds the master's key: in memory only)
loaded=/run/kiwi-wg0.loaded
forget() { have=''; rm -f "$loaded"; }
down() { forget; wg-quick down "$conf" >/dev/null 2>&1; exit 0; }
trap down TERM INT
asked='' nap=''
trap 'asked=1; [ -z "$nap" ] || kill "$nap" 2>/dev/null' USR1
said() {        # SUM: wg0 has the wg0.conf with this SHA-256 now (the one looked at before it was loaded: a newer one is loaded next)
  printf '%s\n' "$1" > "$loaded.new" && mv -f "$loaded.new" "$loaded"
}
peers() {       # load: wg0.conf without the peers that were cut off; cut: the keys of those (a next key goes with the first one); addresses: theirs
  awk -v list="$cut" -v want="$1" '
    function done_with() {
        if (peer && !key) bad = 1
        if (!out) { if (want == "load") printf "%s", text } else if (want == "cut") print key
        n = split(ips, ip, /[ ,]+/); for (i = 1; i <= n; i++) if (out) gave[ip[i]]; else has[ip[i]]
        text = ips = ""; out = 0 }
    BEGIN {
        while ((r = getline line < list) > 0) {
            gone[line] = 1      # (a line that names no peer cuts nobody off, and the others count)
        }
        if (r < 0) bad = 1
    }
    /^[ \t]*\[Interface\]/ { interface = 1 }
    /^[ \t]*PrivateKey[ \t]*=[ \t]*[^ \t#]/ { private = 1 }
    /^# .* \([0-9A-Za-z._-]+\)$/ { named = substr($NF, 2, length($NF) - 2); next_of = "" }
    # (the next key is named before the first block ends: a cut against either key takes both blocks out)
    /^# Next = / { next_of = $4; if ((id " " $5) in gone) out = 1 }
    # Only the next key shares an ID. A peer with no name must never take the previous one.
    /^[ \t]*\[/ { done_with(); peer = /\[Peer\]/; first = next_of; if (!first) id = named; named = next_of = key = "" }
    /^[ \t]*PublicKey[ \t]*=/ {
        key = $0; sub(/^[^=]*=[ \t]*/, "", key); sub(/[ \t#].*/, "", key)
        if (id != "" && ((id " " key) in gone || (first != "" && (id " " first) in gone))) out = 1
    }
    /^[ \t]*AllowedIPs[ \t]*=/ {
        a = $0; sub(/^[^=]*=[ \t]*/, "", a); sub(/[ \t]*(#.*)?$/, "", a); gsub(/\t/, " ", a)
        if (a != "") ips = ips (ips ? " " : "") a
    }
    { text = text $0 "\n" }
    END { done_with(); if (want == "addresses") {
        if (bad || !interface || !private) exit 1
        for (a in gave) if (!(a in has) && a !~ /:/) {
            if (a !~ /^[0-9.]+(\/[0-9]+)?$/) exit 1
            print a
        }
    } }' "$conf"
}
to_load() {     # the file to load; fails when the one without the cut peers did not come out whole
  if [ ! -s "$cut" ]; then echo "$conf"; return 0; fi
  (umask 077; mkdir -p "${ready%/*}" && peers load > "$ready") 2>/dev/null || return 1
  [ $(($(grep -c '^\[Peer\]' "$ready") + $(peers cut | grep -c .))) = "$(grep -c '^\[Peer\]' "$conf")" ] || return 1
  echo "$ready"
}
drop() {        # off wg0, whatever put them there: a cut may come while wg0.conf is being loaded
  [ -s "$cut" ] || return 0
  local key keys failed=0
  keys=$(peers cut) || return 1
  for key in $keys; do wg set wg0 peer "$key" remove || failed=1; done
  return "$failed"
}
if [ "${1:-}" = cut-addresses ]; then [ -s "$conf" ] && peers addresses; exit; fi
if [ ! -s "$conf" ]; then
  echo "vpn-server: $conf is missing. Kiwi-server renders it from the network's data." >&2
  sleep 30
  exit 1
fi
look() { sha256sum "$conf" 2>/dev/null && { [ ! -e "$cut" ] || sha256sum "$cut" 2>/dev/null; }; }
remember() {
  local after
  if drop && after=$(look) && [ "$after" = "$1" ] && said "${after%% *}"; then have=$after
  else forget; fi
}
forget || exit 1
# Docker starts the same container again after a restart, and its /run is as it was left. What an earlier start noted there says nothing
# about this one: a number in kiwi-worker that another process has by now kept the link to the other master away. (Not above
# cut-addresses: start.sh asks for those while the VPN server runs)
rm -f /run/kiwi-*
if command -v kiwi-iptables >/dev/null 2>&1; then kiwi-iptables || exit 1; fi
bash /etc/wireguard/start.sh closed || { echo "vpn-server: The firewall could not close. The VPN will stay down." >&2; exit 1; }       # before wg0 is there
before=$(look) || before=''
# at a start, all of wg0.conf when that file did not come out whole, and drop right after
from=$(to_load) || from=$conf
wg-quick up "$from" || { [ "$from" != "$conf" ] && wg-quick up "$conf"; } || exit 1
rm -f "$ready"
remember "$before"
declare -A seen=()      # KEY: the bytes it had sent at the last look
declare -A at=()        # OLD: the key that has the address. wg0.conf names the first one: a changed one is loaded without moving it
declare -A tie=()       # OLD: both shook hands in the same second: nobody knows which came last
next() {        # each machine with a next key: its address to the key that sent something since the last look
  local shook holds got old new addr so sn ro rn to said=''
  if grep -q '^# Next = ' "$conf"; then
    shook=$(wg show wg0 latest-handshakes); holds=$(wg show wg0 allowed-ips); got=$(wg show wg0 transfer)
    while read -r _ _ _ old new addr; do
      [ -n "$addr" ] || continue
      # (a PC at home: neither of its keys has the address, its site's node has. home.sh sees to it)
      if [ -e "/dev/shm/kiwi-home/at/${addr%/32}" ]; then said+="$old $new $addr $([ "${at[$old]:-}" = "$new" ] && echo new || echo old)"$'\n'; continue; fi
      ro=$(awk -v k="$old" '$1 == k {print $2}' <<< "$got"); rn=$(awk -v k="$new" '$1 == k {print $2}' <<< "$got")
      [ -n "$ro" ] && [ -n "$rn" ] || continue          # (not both on wg0: a conf that did not load)
      if [ "${at[$old]:-}" = "$new" ]; then to=$new; else to=$old; fi
      # (not by the handshakes alone: they count in seconds, and two in the same one left the machine out until its next, 2 minutes)
      if [ "$ro" != "${seen[$old]:-0}" ] && [ "$rn" != "${seen[$new]:-0}" ]; then
        so=$(awk -v k="$old" '$1 == k {print $2}' <<< "$shook"); sn=$(awk -v k="$new" '$1 == k {print $2}' <<< "$shook")
        tie[$old]=''
        if [ "${sn:-0}" -gt "${so:-0}" ]; then to=$new; elif [ "${sn:-0}" -lt "${so:-0}" ]; then to=$old; else to=$new; tie[$old]=1; fi
      elif [ "$ro" != "${seen[$old]:-0}" ]; then to=$old; tie[$old]=''
      elif [ "$rn" != "${seen[$new]:-0}" ]; then to=$new; tie[$old]=''
      # a tie, and silence since: what a key without the address sends is not counted, so each has it in turn until one is heard
      elif [ -n "${tie[$old]:-}" ]; then if [ "$to" = "$new" ]; then to=$old; else to=$new; fi; fi
      seen[$old]=$ro; seen[$new]=$rn
      if ! awk -v k="$to" -v a="$addr" '$1 == k {for (i = 2; i <= NF; i++) if ($i == a) f = 1} END {exit !f}' <<< "$holds"; then
        wg set wg0 peer "$to" allowed-ips "$addr" || continue
        echo "vpn-server: $addr answers through its $([ "$to" = "$new" ] && echo next || echo first) WireGuard key now."
      fi
      at[$old]=$to
      said+="$old $new $addr $([ "$to" = "$new" ] && echo new || echo old)"$'\n'
    done < <(grep '^# Next = ' "$conf")
  fi
  printf '%s' "$said" > /run/kiwi-next.new && mv -f /run/kiwi-next.new /run/kiwi-next
}
# A start of the firewall that did not come to its end is made again: at once when it was cut off, every minute when its rules were refused
firewall() {
  local word=''
  read -r word _ 2>/dev/null < /run/kiwi-firewall
  if [ "$word" = open ]; then retry=0; return; fi
  if [ "$SECONDS" -lt "$retry" ] || { [ "$word" = closed ] && [ "$SECONDS" -lt "$again" ]; }; then return; fi
  bash /etc/wireguard/start.sh again
  again=$((SECONDS + 60))
  retry=$again
}
again=60 retry=0
next
echo "vpn-server: wg0 is up with $(wg show wg0 peers | grep -c .) peers."
while :; do
  if [ -z "$asked" ]; then
    if grep -q '^# Next = ' "$conf" 2>/dev/null; then sleep 2 & else sleep 10 & fi
    nap=$!
    [ -z "$asked" ] || kill "$nap" 2>/dev/null       # (USR1 came while the pause began)
    wait "$nap"
  fi
  asked='' nap=''
  firewall
  now=$(look) || continue
  if [ "$now" = "$have" ]; then next; drop; continue; fi
  forget || continue
  # with a change, never the file that still has a cut peer, nor one that did not come out whole (an empty one would take
  # every peer off; the key is there however it is spaced, as wg reads it): wg0 keeps the peers it has then
  if from=$(to_load) && stripped=$(wg-quick strip "$from") && grep -qE '^[[:blank:]]*PrivateKey[[:blank:]]*=[[:blank:]]*[^[:blank:]]' <<< "$stripped" \
     && wg syncconf wg0 <(printf '%s\n' "$stripped"); then
    remember "$now"
    next            # (the conf put each address back on the first key: it goes to the one that had it)
    [ ! -s /etc/wireguard/home.conf ] || bash /etc/wireguard/home.sh again      # (and a PC's at home to its node)
    echo "vpn-server: wg0 now has $(wg show wg0 peers | grep -c .) peers from $conf."
  else
    drop
    echo "vpn-server: $conf did not load. The VPN server will try again." >&2
  fi
  rm -f "$ready"
done
