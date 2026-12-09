#!/usr/bin/env bash
# macOS live smoke test. Needs root (BPF + raw sockets):
#
#   task build && sudo test/integration/macos-smoke.sh [capture-interface]
#
# Captures on the default-route interface (or $1), sends ERSPAN to 127.0.0.1
# and ::1, receives on lo0, and generates ICMP to the default gateway.
set -euo pipefail
cd "$(dirname "$0")/../.."
E=${E:-./bin/erspan}
[[ $(id -u) -eq 0 ]] || { echo "run with sudo"; exit 1; }
[[ -x $E ]] || { echo "build first: task build"; exit 1; }

IFACE=${1:-$(route -n get default | awk '/interface:/{print $2}')}
GW=$(route -n get default | awk '/gateway:/{print $2}')
echo "capture interface: $IFACE   traffic: ping $GW"
tmp=$(mktemp -d)
fail=0
check() { if eval "$2"; then echo "  ok   $1"; else echo "  FAIL $1   [$2]"; fail=1; fi; }
stat() { grep '^final:' "$1" | sed -E "s/.* $2=([0-9]+).*/\1/"; }

for dest in 127.0.0.1 ::1; do
  d=$tmp/${dest//[:.]/_}
  mkdir -p "$d"
  echo "== dest $dest"
  tcpdump -i lo0 -n -U -w "$d/unreach.pcap" \
    '(icmp[icmptype]==3 and icmp[icmpcode]==2) or (icmp6 and ip6[40]==4 and ip6[41]==1)' 2>/dev/null &
  tpid=$!
  "$E" recv -i lo0 --json --stats-interval=0 >"$d/recs.json" 2>"$d/recv.err" &
  rpid=$!
  sleep 1
  "$E" send -i "$IFACE" -d "$dest" --session-id 21 --stats-interval=0 >/dev/null 2>"$d/send.err" &
  spid=$!
  sleep 1
  ping -q -c 5 -i 0.2 "$GW" >/dev/null || true
  sleep 1
  kill -TERM $spid; wait $spid || true
  sleep 0.5
  kill -TERM $rpid; wait $rpid || true
  kill $tpid; wait $tpid 2>/dev/null || true
  sed 's/^/    send: /' "$d/send.err"
  sed 's/^/    recv: /' "$d/recv.err"

  sent=$(stat "$d/send.err" sent)
  decoded=$(stat "$d/recv.err" decoded)
  check "sender sent packets" "[[ ${sent:-0} -gt 0 ]]"
  # Other traffic on $IFACE is mirrored too, so the receiver may see more
  # than the pings, but it must see everything that was sent.
  check "receiver decoded all sent ($decoded == $sent)" "[[ ${decoded:--1} -eq ${sent:--2} ]]"
  check "ICMP echo to gateway seen" "[[ $(grep -c '\"protocol\":\"ICMP\"' "$d/recs.json") -ge 5 ]]"
  check "no sequence loss" "[[ $(stat "$d/recv.err" seq-lost) -eq 0 ]]"
  check "no ICMP protocol-unreachable on lo0" "[[ $(tcpdump -r "$d/unreach.pcap" 2>/dev/null | wc -l) -eq 0 ]]"
done

rm -rf "$tmp"
[[ $fail -eq 0 ]] && echo "== MACOS SMOKE PASSED" || { echo "== MACOS SMOKE FAILED"; exit 1; }
