#!/usr/bin/env bash
# E2 (Task 3): what packet sizes, timing and counts reveal about TLS readings.
# E4 (Task 5): the same runs with fixed-size padding (--pad 128) and what it costs.
# Every run is one TLS session; captures on the radio (hwsim0), the AP mirror and inside sta2.
set -u
. /opt/rss-capstone-opt4/scripts/lab.sh
RUN=$OPT/data/e2_e4_metadata; rm -rf "$RUN"
start_lab "$RUN" || exit 1
start_gateways
printf 'run\tstation\tsrc\tmac\tdevice\tcount\tinterval\ttemp\tpad\tt_start\tt_end\n' > "$RUN/runs.tsv"

one() {   # name station device count interval temp pad
  local name=$1 sta=$2 dev=$3 n=$4 iv=$5 temp=$6 pad=$7 ip mac t0 t1
  ip=10.0.0.${sta#sta}; mac=00:00:00:00:00:0${sta#sta}
  cap_start "$name"
  t0=$(date +%s.%N)
  cli_wait "$sta python3 $OPT/scripts/tls_sensor.py --device $dev --count $n --interval $iv --temp $temp --pad $pad"
  t1=$(date +%s.%N)
  cap_stop "$name"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$sta" "$ip" "$mac" "$dev" "$n" "$iv" "$temp" "$pad" "$t0" "$t1" >> "$RUN/runs.tsv"
  python3 $OPT/scripts/analyze_meta.py "$RUN/$name-radio.pcap" --radio --src "$ip" --src-mac "$mac" --n "$n" --label "$name" > "$RUN/$name-radio.meta.json"
  python3 $OPT/scripts/analyze_meta.py "$RUN/$name-gateway.pcap" --src "$ip" --n "$n" --label "$name" > "$RUN/$name-gateway.meta.json"
  jq -c '{label, sizes: .readings.size_min, max: .readings.size_max, ia: .readings.ia_mean_s, hs: .handshake_sizes, tot: .totals}' "$RUN/$name-radio.meta.json"
  sleep 3   # keep runs apart in time for the rate rules
}

# --- unpadded: the leak (Task 3) ---
one u_normal_22   sta1 sensor-A 20 0.4   22.0  0
one u_anom_85     sta1 sensor-A 20 0.4   85.0  0
one u_anom_104    sta1 sensor-A 20 0.4   104.5 0
one u_healthy_B   sta3 sensor-B 20 0.4   24.0  0
one u_noisy_85    sta1 sensor-A 70 0.015 85.0  0
# --- padded to 128 bytes: the countermeasure (Task 5) ---
one p_normal_22   sta1 sensor-A 20 0.4   22.0  128
one p_anom_85     sta1 sensor-A 20 0.4   85.0  128
one p_anom_104    sta1 sensor-A 20 0.4   104.5 128
one p_healthy_B   sta3 sensor-B 20 0.4   24.0  128
one p_noisy_85    sta1 sensor-A 70 0.015 85.0  128

log "Suricata alerts during these runs (live)"
jq -r 'select(.event_type=="alert") | "\(.alert.signature_id) \(.src_ip)"' $SURI_LOG/eve.json | sort | uniq -c
stop_lab
python3 $OPT/scripts/summarize_meta.py "$RUN"
