#!/usr/bin/env bash
# E5 (stretch goal): repeat the Task 3 measurement with TLS 1.2 and TLS 1.3.
# What the radio shows: the certificate name (rss-s4-lab-server, as in Session 4
# homework idea 3), the handshake sizes and the per-reading record overhead.
set -u
. /opt/rss-capstone-opt4/scripts/lab.sh
RUN=$OPT/data/e5_tls12_vs_13; rm -rf "$RUN"
start_lab "$RUN" || exit 1
start_gateways
for v in 1.2 1.3; do
  n=tls${v/./}
  cap_start "$n"
  cli_wait "sta1 python3 $OPT/scripts/tls_sensor.py --device sensor-A --count 10 --interval 0.4 --temp 22 --tls-max $v" | tee "$RUN/$n-sensor.txt"
  cap_stop "$n"
  python3 $OPT/scripts/analyze_meta.py "$RUN/$n-radio.pcap" --radio --n 10 --label "$n" > "$RUN/$n-radio.meta.json"
  sleep 2
done
stop_lab
log "TABLE ($RUN/table_tls_versions.txt)"
{
printf '%-8s %-16s %-22s %-14s %s\n' version reading_sizes handshake_segments cert_name_lines 'cipher (sensor output)'
for v in 1.2 1.3; do
  n=tls${v/./}; m="$RUN/$n-radio.meta.json"
  printf '%-8s %-16s %-22s %-14s %s\n' "$v" "$(jq -c '.readings.sizes|unique' "$m")" "$(jq -c .handshake_sizes "$m")" \
    "$(grep -a -c rss-s4-lab-server "$RUN/$n-radio.txt")" \
    "$(grep -o 'TLS_VERSION=.*' "$RUN/$n-sensor.txt")"
done
} | tee "$RUN/table_tls_versions.txt"
