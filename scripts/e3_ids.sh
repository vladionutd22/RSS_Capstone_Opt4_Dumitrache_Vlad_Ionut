#!/usr/bin/env bash
# E3 (Task 4): does the IDS still see the noisy sensor once telemetry is TLS?
# Each step reports the alerts it added (per SID) and what the mirror (= what
# Suricata inspects) carried, so every alert can be tied to a burst of known size.
set -u
. /opt/rss-capstone-opt4/scripts/lab.sh
RUN=$OPT/data/e3_ids; rm -rf "$RUN"
start_lab "$RUN" || exit 1
start_gateways
SIDS="1000004 1000040 1000041 1000045 1000042 1000043 1000044"
snap() { for s in $SIDS; do printf '%s ' "$(jq -c "select(.event_type==\"alert\" and .alert.signature_id==$s)" $SURI_LOG/eve.json | wc -l)"; done; }
printf 'step\tsent\tmirror_pkts_to_gw\tmirror_syn_to_gw\tmirror_payload_pkts\t%s\n' "$(echo $SIDS | tr ' ' '\t')" > "$RUN/ids_steps.tsv"

step() {   # name, description, then the station commands
  local name=$1 desc=$2; shift 2
  log "STEP $name: $desc"
  read -r -a before <<< "$(snap)"
  cap_start "$name"
  for c in "$@"; do cli_wait "$c" | tail -2; done
  cap_stop "$name" >/dev/null
  sleep 4   # let Suricata flush eve.json
  read -r -a after <<< "$(snap)"
  local f="$RUN/$name-mirror.pcap" pk syn pay row=""
  pk=$(tcpdump -r "$f" -n 'dst host 10.0.0.2' 2>/dev/null | wc -l)
  syn=$(tcpdump -r "$f" -n 'dst host 10.0.0.2 and tcp[tcpflags] & tcp-syn != 0' 2>/dev/null | wc -l)
  pay=$(tcpdump -r "$f" -n 'dst host 10.0.0.2 and (udp or (tcp and (tcp[tcpflags] & tcp-push != 0)))' 2>/dev/null | wc -l)
  for i in "${!before[@]}"; do row+="$(( after[i] - before[i] ))"$'\t'; done
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$desc" "$pk" "$syn" "$pay" "${row%$'\t'}" >> "$RUN/ids_steps.tsv"
  echo "mirror: $pk pkts to gw, $syn SYN, $pay payload pkts | new alerts [$SIDS]: ${row//$'\t'/ }"
  sleep 3   # every threshold window (max 10 s) separates the steps
}

U="python3 $SDWN/scripts/iot_sender.py"
T="python3 $OPT/scripts/tls_sensor.py"
# Before the change: the course setup (UDP), Lab 3 step 4.7 exactly
step s1_udp_burst   "UDP 70 readings @15ms 85C (Lab3 4.7)" "sta1 $U --device sensor-A --count 70 --interval 0.015 --temp 85"
step s2_udp_normal  "UDP 5 readings @0.4s 24C sta3"        "sta3 $U --device sensor-B --count 5 --interval 0.4 --temp 24"
# After the change: the same burst over TLS
step s3_tls_burst   "TLS 70 readings @15ms 85C, 1 session" "sta1 $T --device sensor-A --count 70 --interval 0.015 --temp 85"
step s4_tls_normal  "TLS 5 readings @0.4s 24C sta3"        "sta3 $T --device sensor-B --count 5 --interval 0.4 --temp 24"
# Known-size bursts: packets or connections?
step s5_tls_20_one  "TLS 20 readings @20ms, 1 session"     "sta1 $T --device sensor-A --count 20 --interval 0.02 --temp 22"
step s6_tls_8_conn  "TLS 8 sessions x 1 reading"           "sta1 sh -c 'for i in 1 2 3 4 5 6 7 8; do $T --device sensor-A --count 1 --interval 0.01 --temp 22 >/dev/null; done; echo 8 sessions done'"
# Payload rule: where it works and where it fails
step s7_udp_95      "UDP 3 readings 95C"                   "sta1 $U --device sensor-A --count 3 --interval 0.4 --temp 95"
step s8_udp_8_5     "UDP 3 readings 8.5C"                  "sta1 $U --device sensor-A --count 3 --interval 0.4 --temp 8.5"
step s9_tls_85_slow "TLS 3 readings 85C @0.4s"             "sta1 $T --device sensor-A --count 3 --interval 0.4 --temp 85"

stop_lab
log "summary ($RUN/ids_steps.tsv)"
column -t -s $'\t' "$RUN/ids_steps.tsv"
