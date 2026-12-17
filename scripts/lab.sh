#!/usr/bin/env bash
# Shared harness for the Option 4 experiments (source it; run as root on the lab VM).
# It reproduces Lab 3 Scenario 4 steps 4.2-4.4 non-interactively:
#   Terminal A (POX)  -> background process
#   Terminal B (CLI)  -> topology.py kept alive through a FIFO; station commands
#                        ("mininet-wifi> staN cmd") run with nsenter in the station's
#                        network namespace, which is what the CLI does, but synchronously
#   Terminal C (IDS)  -> Suricata on the mon-ids mirror, course rules + opt4.rules
OPT=/opt/rss-capstone-opt4
SDWN=/opt/sdwn-lab
S4=/opt/rss-session4
RULES=$OPT/state/combined.rules
SURI_LOG=/var/log/suricata-sdwn
FIFO=/tmp/opt4-cli.fifo

log() { printf '\n===== %s  [%s]\n' "$*" "$(date -u +%H:%M:%S.%3NZ)"; }

# Send one line to the real mininet-wifi> prompt (only used for 'exit').
cli() { printf '%s\n' "$1" >&3; }
# Equivalent of "mininet-wifi> staN <command>", blocking until it ends.
cli_wait() {
  local node=${1%% *} cmd=${1#* } pid
  pid=$(pgrep -f "^bash --norc --noediting -is mininet:$node\$" | head -1)
  [ -n "$pid" ] || { echo "no such node: $node"; return 1; }
  log "MININET-WIFI> $1"
  nsenter -t "$pid" -n -- sh -c "$cmd"
}

start_lab() {   # $1 = run directory for this experiment's evidence
  RUN=$1; mkdir -p "$RUN"
  log "reset (Lab 3 step 4.2)"
  install -m 644 $SDWN/scripts/sdwn_learning.py /opt/pox/ext/sdwn_learning.py
  systemctl start openvswitch-switch; systemctl stop suricata
  ip link del mon-ovs 2>/dev/null || true
  pkill -f 'pox.py openflow.of_01' 2>/dev/null; pkill -f tls_gateway.py 2>/dev/null; pkill -f iot_gateway.py 2>/dev/null
  # Its main thread is named Suricata-Main, so match the command line. A leftover sensor
  # re-attaches to the new mon-ids and writes into the same eve.json: refuse to go on.
  pkill -INT -f '^suricata --af-packet' 2>/dev/null; sleep 2
  pgrep -af '^suricata --af-packet' && { echo "STOP: an older Suricata is still running"; return 1; }
  mn -c >/dev/null 2>&1
  cat $SDWN/config/suricata.rules $OPT/config/opt4.rules > "$RULES"
  bash $SDWN/scripts/prepare_sensor.sh >/dev/null
  suricata -T -c $SDWN/config/suricata.yaml -S "$RULES" -l $SURI_LOG 2>&1 | tail -1

  log "Terminal A: POX"
  (cd /opt/pox && sudo -u vlad python3 pox.py openflow.of_01 --address=127.0.0.1 --port=6633 sdwn_learning >"$RUN/pox.log" 2>&1) &
  sleep 3
  log "Terminal B: topology"
  rm -f $FIFO; mkfifo $FIFO
  script -qfec "env PYTHONPATH=/opt/mininet-wifi /home/vlad/mininet-wifi-venv/bin/python $SDWN/topology.py" /dev/null <$FIFO >"$RUN/mininet.log" 2>&1 &
  exec 3>$FIFO
  for _ in $(seq 120); do grep -aq 'mininet-wifi>' "$RUN/mininet.log" && break; sleep 1; done
  grep -aq 'mininet-wifi>' "$RUN/mininet.log" || { echo "CLI NOT READY"; tail -20 "$RUN/mininet.log"; return 1; }
  cli_wait "sta1 ping -c 3 10.0.0.2"; cli_wait "sta3 ping -c 3 10.0.0.2"

  log "mirror + Suricata (Terminal C)"
  bash $SDWN/scripts/mirror.sh >"$RUN/mirror.log" 2>&1 || { cat "$RUN/mirror.log"; return 1; }
  : > $SURI_LOG/eve.json   # only this experiment's events
  suricata --af-packet=mon-ids -k none -c $SDWN/config/suricata.yaml -S "$RULES" -l $SURI_LOG >"$RUN/suricata.log" 2>&1 &
  SURI_PID=$!
  for _ in $(seq 60); do grep -q 'Engine started' "$RUN/suricata.log" && break; sleep 1; done
  grep -q 'Engine started' "$RUN/suricata.log" && echo "Suricata engine started" || { tail "$RUN/suricata.log"; return 1; }
  ip link set hwsim0 up 2>/dev/null && echo "hwsim0 available" || echo "hwsim0 NOT available"
}

# Gateways inside sta2: the UNCHANGED UDP gateway (plaintext control, 56830) and the TLS copy (8883).
start_gateways() {
  cli_wait "sta2 sh -c 'python3 -u $SDWN/scripts/iot_gateway.py --bind 10.0.0.2 --port 56830 --log $RUN/udp-gateway.jsonl > $RUN/udp-gateway-console.log 2>&1 & echo \$! > $RUN/udp-gateway.pid'"
  cli_wait "sta2 sh -c 'python3 -u $OPT/scripts/tls_gateway.py --log $RUN/tls-gateway.jsonl > $RUN/tls-gateway-console.log 2>&1 & echo \$! > $RUN/tls-gateway.pid'"
  sleep 2; cli_wait "sta2 ss -ltnu"
  head -1 "$RUN/udp-gateway-console.log" "$RUN/tls-gateway-console.log"
}

# Captures. $1 = name. Radio = hwsim0 (802.11 data frames, as Session 4 'air');
# gateway = inside sta2 on sta2-wlan0 (endpoint, as Session 4 'plain/tls');
# mirror = mon-ids (what Suricata sees).
cap_start() {
  local n=$1
  tcpdump -i hwsim0 -n -s 0 -U --immediate-mode -w "$RUN/$n-radio.pcap" type data >"$RUN/$n-radio.tcpdump.log" 2>&1 &
  echo $! > "$RUN/$n-radio.pid"
  tcpdump -i mon-ids -n -s 0 -U --immediate-mode -w "$RUN/$n-mirror.pcap" 'udp port 56830 or tcp port 8883' >"$RUN/$n-mirror.tcpdump.log" 2>&1 &
  echo $! > "$RUN/$n-mirror.pid"
  cli_wait "sta2 sh -c 'tcpdump -i sta2-wlan0 -n -s 0 -U --immediate-mode -w $RUN/$n-gateway.pcap udp port 56830 or tcp port 8883 > $RUN/$n-gateway.tcpdump.log 2>&1 & echo \$! > $RUN/$n-gateway.pid'"
  sleep 1
}
cap_stop() {
  local n=$1; sleep 1
  for w in radio mirror gateway; do kill -INT "$(cat "$RUN/$n-$w.pid")" 2>/dev/null; done
  sleep 2
  for w in radio mirror gateway; do
    rm -f "$RUN/$n-$w.pid"
    tcpdump -r "$RUN/$n-$w.pcap" -n -tt -A 2>/dev/null > "$RUN/$n-$w.txt"
    printf '%-28s %s\n' "$n-$w.pcap" "$(grep -a 'packets captured' "$RUN/$n-$w.tcpdump.log")"
  done
}

stop_lab() {
  log "cleanup (Lab 3 4.end order: gateways, C, B, A)"
  for g in udp tls; do [ -f "$RUN/$g-gateway.pid" ] && kill "$(cat "$RUN/$g-gateway.pid")" 2>/dev/null; done
  sleep 1
  kill -INT $SURI_PID 2>/dev/null; wait $SURI_PID 2>/dev/null
  cp $SURI_LOG/eve.json "$RUN/eve.json"; cp $SURI_LOG/fast.log "$RUN/fast.log" 2>/dev/null
  cli "exit"; sleep 10; exec 3>&-
  pkill -f 'pox.py openflow.of_01'; sleep 1
  ip link del mon-ovs 2>/dev/null || true
  mn -c >/dev/null 2>&1
  ovs-vsctl show | grep -c Bridge | sed 's/^/OVS bridges left: /'
  chown -R vlad:vlad "$RUN"
}

# Alerts per SID in this run's eve.json
alerts() { jq -r 'select(.event_type=="alert") | "\(.alert.signature_id) \(.alert.signature)"' "$RUN/eve.json" | sort | uniq -c; }
