#!/usr/bin/env bash
# E1 (Task 2): prove the TLS readings are hidden, with the Session 4 marker method.
# One capture, two messages: plaintext control first (UNCHANGED UDP sender), then TLS.
# Three capture points: radio (hwsim0), mirror at the AP (mon-ids), inside the gateway (sta2).
set -u
. /opt/rss-capstone-opt4/scripts/lab.sh
RUN=$OPT/data/e1_confidentiality; rm -rf "$RUN"
PLAIN=RSS_OPT4_PLAIN_CTRL
SECRET=RSS_OPT4_TLS_SECRET
start_lab "$RUN" || exit 1
start_gateways
cap_start e1
cli_wait "sta1 python3 $SDWN/scripts/iot_sender.py --device $PLAIN --count 5 --interval 0.4 --temp 22"
cli_wait "sta1 python3 $OPT/scripts/tls_sensor.py --device $SECRET --count 5 --interval 0.4 --temp 22"
cap_stop e1
log "what each gateway decoded"
jq -c '{device,seq,temp_c,src_ip}' "$RUN/udp-gateway.jsonl" | head -2
jq -c '{device,seq,temp_c,src_ip,tls_version}' "$RUN/tls-gateway.jsonl" | head -2
stop_lab

log "TABLE (Session 4 homework Table 1 style); every number from the named file"
printf '%-22s %8s %8s %8s %8s %8s\n' capture packets plain tls 10.0.0.2 DataIV
for w in radio mirror gateway; do
  f="$RUN/e1-$w.txt"
  printf '%-22s %8s %8s %8s %8s %8s\n' "e1-$w.txt" \
    "$(grep -a -o '^[0-9]* packets captured' "$RUN/e1-$w.tcpdump.log" | cut -d' ' -f1)" \
    "$(grep -a -c $PLAIN "$f")" "$(grep -a -c $SECRET "$f")" \
    "$(grep -a -c -F 10.0.0.2 "$f")" "$(grep -a -c 'Data IV' "$f")"
done | tee "$RUN/table1.txt"
echo "gateway decrypted: udp=$(grep -c $PLAIN "$RUN/udp-gateway.jsonl") tls=$(grep -c $SECRET "$RUN/tls-gateway.jsonl")" | tee -a "$RUN/table1.txt"
