#!/usr/bin/env bash
# Re-run the capture analysis on existing E2/E4 and E5 captures (no new traffic).
set -eu
OPT=/opt/rss-capstone-opt4
R=$OPT/data/e2_e4_metadata
tail -n +2 "$R/runs.tsv" | while IFS=$'\t' read -r name sta ip mac dev n iv temp pad t0 t1; do
  python3 $OPT/scripts/analyze_meta.py "$R/$name-radio.pcap" --radio --src "$ip" --src-mac "$mac" --n "$n" --label "$name" > "$R/$name-radio.meta.json"
  python3 $OPT/scripts/analyze_meta.py "$R/$name-gateway.pcap" --src "$ip" --n "$n" --label "$name" > "$R/$name-gateway.meta.json"
done
python3 $OPT/scripts/summarize_meta.py "$R"
R5=$OPT/data/e5_tls12_vs_13
for n in tls12 tls13; do
  python3 $OPT/scripts/analyze_meta.py "$R5/$n-radio.pcap" --radio --n 10 --label "$n" > "$R5/$n-radio.meta.json"
  jq -c '{label, sizes: (.readings.sizes|unique), hs: .handshake_sizes, pk: .totals.packets}' "$R5/$n-radio.meta.json"
done
