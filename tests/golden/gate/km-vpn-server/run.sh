#!/bin/bash
# plain WireGuard (vpn-server's wg_easy off; kiwi-server's docs/design/wireguard-plain.md): wg0.conf comes from the
# network's data, rendered by kiwi-server. A changed wg0.conf (a new peer, one gone, a new address) is loaded into the
# running interface (wg syncconf): nobody is dropped and nothing restarts. wg0's PostUp runs start.sh, as with wg-easy.
#
# A machine that gets a new WireGuard key (kiwi-server rotate NETWORK machine-key) stands in wg0.conf twice meanwhile: the
# peer with the key it has, and one with its next key ("# Next = OLD NEW ADDRESS/32" above it), which has no address there.
# WireGuard gives an address to one peer only, so it goes to the one of the two that sent something last: the key the machine
# has works until its first handshake with the next one, and works again when it goes back. /run/kiwi-next says who has it
set -u
conf=/etc/wireguard/wg0.conf
down() { wg-quick down "$conf" >/dev/null 2>&1; exit 0; }
trap down TERM INT
if [ ! -s "$conf" ]; then
  echo "vpn-server: $conf is missing: kiwi-server renders it from the network's data (secrets/wg-easy/<name>.conf)" >&2
  sleep 30
  exit 1
fi
wg-quick up "$conf" || exit 1
declare -A seen=()      # KEY: the bytes it had sent at the last look
declare -A at=()        # OLD: the key that has the address. wg0.conf names the first one: a changed one is loaded without moving it
declare -A tie=()       # OLD: both shook hands in the same second: nobody knows which came last
next() {        # each machine with a next key: its address to the key that sent something since the last look
  local shook holds got old new addr so sn ro rn to said=''
  if grep -q '^# Next = ' "$conf"; then
    shook=$(wg show wg0 latest-handshakes); holds=$(wg show wg0 allowed-ips); got=$(wg show wg0 transfer)
    while read -r _ _ _ old new addr; do
      [ -n "$addr" ] || continue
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
      if ! awk -v k="$to" -v a="$addr" '$1 == k && $2 == a {f = 1} END {exit !f}' <<< "$holds"; then
        wg set wg0 peer "$to" allowed-ips "$addr" || continue
        echo "vpn-server: $addr answers through its $([ "$to" = "$new" ] && echo next || echo first) WireGuard key now"
      fi
      at[$old]=$to
      said+="$old $new $addr $([ "$to" = "$new" ] && echo new || echo old)"$'\n'
    done < <(grep '^# Next = ' "$conf")
  fi
  printf '%s' "$said" > /run/kiwi-next.new && mv -f /run/kiwi-next.new /run/kiwi-next
}
have=$(sha256sum "$conf")
next
echo "vpn-server: wg0 is up with $(grep -c '^\[Peer\]' "$conf") peers"
while :; do
  if grep -q '^# Next = ' "$conf" 2>/dev/null; then sleep 2 & else sleep 10 & fi
  wait $!
  now=$(sha256sum "$conf" 2>/dev/null) || continue
  if [ "$now" = "$have" ]; then next; continue; fi
  if wg syncconf wg0 <(wg-quick strip "$conf"); then
    have=$now
    next            # (the conf put each address back on the first key: it goes to the one that had it)
    echo "vpn-server: wg0 has the peers of $conf now ($(grep -c '^\[Peer\]' "$conf"))"
  else
    echo "vpn-server: wg syncconf refused $conf; wg0 keeps the peers it had" >&2
  fi
done
