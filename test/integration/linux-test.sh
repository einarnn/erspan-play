#!/usr/bin/env bash
# Linux live integration test; runs as root inside a privileged container
# (see run-linux.sh). Topology:
#
#   root ns: veth0 10.99.0.1 fd00:99::1   <-- erspan send captures here and
#      |                                       sends ERSPAN back out of it
#   peer ns: veth1 10.99.0.2 fd00:99::2   <-- traffic source; erspan recv
#
# Sending ERSPAN out of the captured interface exercises the feedback-loop
# exclusion filter.
set -euo pipefail
export GOFLAGS=-buildvcs=false
cd /src

echo "== go test ./... (as root, includes raw-socket tests)"
go test -count=1 ./...
go build -o /tmp/erspan ./cmd/erspan
E=/tmp/erspan

ip netns add peer
ip link add veth0 type veth peer name veth1
ip link set veth1 netns peer
ip addr add 10.99.0.1/24 dev veth0
ip -6 addr add fd00:99::1/64 dev veth0 nodad
ip link set veth0 up
ip netns exec peer ip addr add 10.99.0.2/24 dev veth1
ip netns exec peer ip -6 addr add fd00:99::2/64 dev veth1 nodad
ip netns exec peer ip link set veth1 up
ip netns exec peer ip link set lo up

fail=0
check() { # description, shell condition
  if eval "$2"; then echo "  ok   $1"; else echo "  FAIL $1   [$2]"; fail=1; fi
}
stat() { # file, counter name -> value from the "final:" line
  grep '^final:' "$1" | sed -E "s/.* $2=([0-9]+).*/\1/"
}
jcount() { # file, jq select expression
  jq -c "select($2)" "$1" | wc -l
}

scenario() { # name dest oversize recv-iface("" = default) session max-inner
  local name=$1 dest=$2 oversize=$3 riface=$4 sid=$5 maxinner=$6
  local d=/tmp/$name
  mkdir -p "$d"
  echo "== $name: dest=$dest oversize=$oversize recv-iface=${riface:-default}"

  # ICMP protocol-unreachable (v4) / unrecognised next header (v6) must not appear.
  tcpdump -i veth0 -n -U -w "$d/unreach.pcap" \
    '(icmp[icmptype]==3 and icmp[icmpcode]==2) or (icmp6 and ip6[40]==4 and ip6[41]==1)' 2>/dev/null &
  local tpid=$!
  ip netns exec peer "$E" recv ${riface:+-i "$riface"} --json --stats-interval=0 -w "$d/inner.pcap" \
    >"$d/recs.json" 2>"$d/recv.err" &
  local rpid=$!
  sleep 1
  "$E" send -i veth0 -d "$dest" --session-id "$sid" --oversize "$oversize" --stats-interval=0 \
    >/dev/null 2>"$d/send.err" &
  local spid=$!
  sleep 1

  ip netns exec peer ping -q -c 5 -i 0.2 10.99.0.1 >/dev/null
  ip netns exec peer ping -q -c 3 -i 0.2 -s 1472 -M do 10.99.0.1 >/dev/null # 1514-byte frames
  ip netns exec peer nc -z -w1 10.99.0.1 22 || true                         # SYN -> RST
  echo hi | ip netns exec peer nc -u -w1 10.99.0.1 5353 || true
  sleep 1

  kill -TERM $spid; wait $spid || true
  sleep 0.5
  kill -TERM $rpid; wait $rpid || true
  kill $tpid; wait $tpid 2>/dev/null || true

  sed 's/^/    send: /' "$d/send.err"
  sed 's/^/    recv: /' "$d/recv.err"
  local sent captured decoded
  sent=$(stat "$d/send.err" sent)
  captured=$(stat "$d/send.err" captured)
  decoded=$(stat "$d/recv.err" decoded)

  check "sender sent packets" "[[ $sent -gt 0 ]]"
  check "no feedback loop (captured=$captured)" "[[ $captured -lt 100 ]]"
  check "receiver decoded all sent ($decoded == $sent)" "[[ $decoded -eq $sent ]]"
  check "no sequence loss" "[[ $(stat "$d/recv.err" seq-lost) -eq 0 ]]"
  check "no send errors" "[[ $(stat "$d/send.err" send-errors) -eq 0 ]]"
  check "all records carry session $sid" "[[ $(jcount "$d/recs.json" ".session_id != $sid") -eq 0 ]]"
  check "ICMP echo request+reply seen" "[[ $(jcount "$d/recs.json" '.protocol == "ICMP" and .icmp.type == 8') -ge 8 && $(jcount "$d/recs.json" '.protocol == "ICMP" and .icmp.type == 0') -ge 8 ]]"
  check "TCP SYN to :22 seen" "[[ $(jcount "$d/recs.json" '.protocol == "TCP" and .dst_port == 22 and .tcp_flags == "S"') -ge 1 ]]"
  check "TCP RST from :22 seen" "[[ $(jcount "$d/recs.json" '.protocol == "TCP" and .src_port == 22 and (.tcp_flags | contains("R"))') -ge 1 ]]"
  check "UDP to :5353 seen" "[[ $(jcount "$d/recs.json" '.protocol == "UDP" and .dst_port == 5353 and .src_ip == "10.99.0.2"') -ge 1 ]]"
  check "MACs populated" "[[ $(jcount "$d/recs.json" '.src_mac == "" or .dst_mac == ""') -eq 0 ]]"
  if [[ $oversize == truncate ]]; then
    check "1514-byte frames truncated to $maxinner with T bit" \
      "[[ $(jcount "$d/recs.json" ".truncated and .length == $maxinner") -ge 6 && $(jcount "$d/recs.json" '.length > '$maxinner) -eq 0 ]]"
  else
    check "1514-byte frames carried whole" "[[ $(jcount "$d/recs.json" '.length == 1514 and (.truncated | not)') -ge 6 ]]"
    check "outer fragments reassembled" "[[ $(stat "$d/recv.err" reassembled) -gt 0 ]]"
  fi
  check "inner pcap has every frame (tshark)" "[[ $(tshark -r "$d/inner.pcap" 2>/dev/null | wc -l) -eq $decoded ]]"
  check "no ICMP protocol-unreachable sent" "[[ $(tcpdump -r "$d/unreach.pcap" 2>/dev/null | wc -l) -eq 0 ]]"
}

avals() { # assets.json, mac, field -> "|"-joined values of the asset's field
  jq -r --arg m "$2" --arg f "$3" '.[] | select(.mac == $m and .sub == null) | .fields[$f][]?.value' "$1" | paste -sd'|' -
}
asrcs() { # assets.json, mac, field -> "|"-joined sources of the field's values
  jq -r --arg m "$2" --arg f "$3" '.[] | select(.mac == $m and .sub == null) | .fields[$f][]?.sources[]' "$1" | paste -sd'|' -
}
has() { [[ "|$1|" == *"|$2|"* ]]; }

# Replays a crafted multi-protocol capture (test/integration/plant_test.go)
# through the tunnel and checks the analysis output end to end.
plant() {
  local d=/tmp/plant
  mkdir -p "$d"
  echo "== plant: multi-protocol replay through the tunnel"
  ERSPAN_PLANT_PCAP=$d/plant.pcap go test -count=1 -run TestWritePlantPcap ./test/integration/ >/dev/null
  local n
  n=$(tshark -r "$d/plant.pcap" 2>/dev/null | wc -l)
  ip netns exec peer "$E" recv -i veth1 --session-id 21 --json --stats-interval=0 --output packets,flows,assets \
    --assets "$d/assets.json" --flows "$d/flows.jsonl" >"$d/out.json" 2>"$d/recv.err" &
  local rpid=$!
  sleep 1
  "$E" send -r "$d/plant.pcap" -d 10.99.0.2 --session-id 21 --stats-interval=0 >/dev/null 2>"$d/send.err"
  sleep 1
  kill -TERM $rpid; wait $rpid || true
  sed 's/^/    send: /' "$d/send.err"
  sed 's/^/    recv: /' "$d/recv.err"

  local o=$d/out.json a=$d/assets.json f=$d/flows.jsonl
  check "replayed all $n frames" "[[ $(stat "$d/send.err" sent) -eq $n && $(stat "$d/recv.err" decoded) -eq $n ]]"
  check "every frame printed as a packet" "[[ $(jcount "$o" '.kind == "packet"') -eq $n ]]"
  local p
  for p in lldp:1 dns:2 modbus:2 tls:5 hl7:2; do
    check "${p%:*} packets identified (>= ${p#*:})" "[[ $(jcount "$o" ".kind == \"packet\" and .app.protocol == \"${p%:*}\"") -ge ${p#*:} ]]"
  done
  check "TLS ClientHello reassembled across segments (SNI)" \
    "[[ $(jcount "$o" '.kind == "packet" and .app.protocol == "tls" and .app.detail.client_hello.sni == "historian.example"') -ge 1 ]]"
  for p in dns modbus tls hl7; do
    check "$p flow ended at shutdown (stdout and --flows)" \
      "[[ $(jcount "$o" ".kind == \"flow\" and .event == \"end\" and .app == \"$p\"") -eq 1 && $(jcount "$f" ".event == \"end\" and .app == \"$p\"") -eq 1 ]]"
  done
  check "TCP flows saw the handshake" "[[ $(jcount "$f" '.event == "end" and .transport == "tcp" and (.handshake | not)') -eq 0 ]]"
  check "asset lines match --assets file" "[[ $(jcount "$o" '.kind == "asset"') -eq $(jq length "$a") && $(jq length "$a") -ge 7 ]]"
  check "LLDP switch named" "has '$(avals "$a" 00:00:0c:aa:00:01 hostname)' plant-sw1"
  check "PLC model from Modbus device ID" "has '$(avals "$a" 00:80:f4:00:00:02 model)' 'BMX P34 2020'"
  check "PLC firmware" "has '$(avals "$a" 00:80:f4:00:00:02 firmware_version)' v2.70"
  check "historian hostname from SNI and cert SAN" \
    "has '$(asrcs "$a" 00:50:56:00:00:10 hostname)' tls.sni && has '$(asrcs "$a" 00:50:56:00:00:10 hostname)' tls.cert.san"
  check "historian vendor from self-signed cert O" "has '$(avals "$a" 00:50:56:00:00:10 vendor)' 'Acme Historian'"
  check "SCADA client TLS fingerprint" "[[ '$(avals "$a" 00:00:0c:00:00:01 fingerprint)' == tls/1/* ]]"
  check "HL7 sender software" "has '$(avals "$a" 00:09:fb:00:00:01 software)' IntelliVue"
  check "HL7 receiver role" "has '$(avals "$a" 00:50:56:00:00:02 role)' hl7-receiver"
  check "DNS server role" "has '$(avals "$a" 00:50:56:00:00:53 role)' dns-server"
}

scenario v4-truncate 10.99.0.2  truncate veth1 11 1464
scenario v6-truncate fd00:99::2 truncate veth1 12 1444
scenario v4-fragment 10.99.0.2  fragment veth1 13 0
scenario v6-fragment fd00:99::2 fragment ""    14 0 # default interface: "any"
plant

if [[ $fail -ne 0 ]]; then
  echo "== INTEGRATION FAILED"
  exit 1
fi
echo "== INTEGRATION PASSED"
