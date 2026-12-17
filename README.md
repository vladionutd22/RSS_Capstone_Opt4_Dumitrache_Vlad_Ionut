# RSS Capstone Option 4: commands in run order

Dumitrache Vlad Ionuț

Report: [RSS_Capstone_Opt4_Dumitrache_Vlad_Ionut_Report.pdf](RSS_Capstone_Opt4_Dumitrache_Vlad_Ionut_Report.pdf) · Demo video: [RSS_Capstone_Opt4_Dumitrache_Vlad_Ionut_Demo.mp4](RSS_Capstone_Opt4_Dumitrache_Vlad_Ionut_Demo.mp4)

Lab VM with Lab 3 set up (`/opt/sdwn-lab`, POX with `sdwn_learning`). Four terminal tabs: A = POX, B = Mininet-WiFi, C = Suricata, D = setup.
Lines starting with `mininet-wifi>` are typed at the Mininet-WiFi prompt in terminal B.

## 0. One-time setup (terminal D)
```bash
# Session 4 files and certificate (Session 4 lab guide 0.3, Scenario 2 step 2.1)
sudo cp -a "$HOME/Downloads/Session4_Encryption_Lab/student_project/." /opt/rss-session4/
sudo bash /opt/rss-session4/scripts/generate_cert.sh
# this folder on the VM
sudo cp -a RSS_Capstone_Opt4_Dumitrache_Vlad_Ionut/. /opt/rss-capstone-opt4/
```

## 1. Preparation
```bash
# terminal tab titles (A, B, C, D)
PS1='\[\e]0;Terminal A - POX\a\][A:POX] \w\$ '             # A
PS1='\[\e]0;Terminal B - WiFi\a\][B:WIFI] \w\$ '           # B
PS1='\[\e]0;Terminal C - Suricata\a\][C:IDS] \w\$ '        # C
PS1='\[\e]0;Terminal D - Setup\a\][D:SETUP] \w\$ '         # D
```
```bash
# D: remove leftovers of earlier runs
sudo pkill -INT -f '^suricata --af-packet'; sudo ip link del mon-ovs 2>/dev/null; sudo mn -c
# D: start Open vSwitch, stop the system Suricata service (Lab 3 step 4.2)
sudo systemctl start openvswitch-switch; sudo systemctl stop suricata
# D: the Session 4 certificate must name IP Address:10.0.0.2
openssl x509 -in /opt/rss-session4/state/server.crt -noout -subject -ext subjectAltName
# D: course rules + Option 4 rules in one file (Suricata takes a single -S)
cat /opt/sdwn-lab/config/suricata.rules /opt/rss-capstone-opt4/config/opt4.rules | sudo tee /opt/rss-capstone-opt4/state/combined.rules >/dev/null
# D: empty IDS log and demo folder
sudo truncate -s 0 /var/log/suricata-sdwn/eve.json
sudo mkdir -p /opt/rss-capstone-opt4/demo && sudo rm -f /opt/rss-capstone-opt4/demo/*
# D: must print PREFLIGHT OK
bash /opt/sdwn-lab/scripts/preflight.sh | tail -1
```

## 2. Start the lab
```bash
# A: controller (leave running)
cd /opt/pox && python3 pox.py openflow.of_01 --address=127.0.0.1 --port=6633 sdwn_learning
# B: Lab 3 topology, unchanged (leave running)
sudo env PYTHONPATH=/opt/mininet-wifi "$HOME/mininet-wifi-venv/bin/python" /opt/sdwn-lab/topology.py
```
```
mininet-wifi> nodes
mininet-wifi> sta1 ping -c 2 sta2
mininet-wifi> sta3 ping -c 2 sta2
```

## 3. Mirror, Suricata, gateways
```bash
# D: mirror ap1-wlan1 to mon-ids
sudo bash /opt/sdwn-lab/scripts/mirror.sh
# C: Suricata on mon-ids (leave running)
sudo suricata --af-packet=mon-ids -k none -c /opt/sdwn-lab/config/suricata.yaml -S /opt/rss-capstone-opt4/state/combined.rules -l /var/log/suricata-sdwn
```
```
# B: original UDP gateway (plaintext control, port 56830) and TLS gateway (port 8883)
mininet-wifi> sta2 sh -c 'python3 -u /opt/sdwn-lab/scripts/iot_gateway.py --log /opt/rss-capstone-opt4/demo/udp-gateway.jsonl > /opt/rss-capstone-opt4/demo/udp-gw.log 2>&1 & echo $! > /opt/rss-capstone-opt4/demo/udp-gw.pid'
mininet-wifi> sta2 sh -c 'python3 -u /opt/rss-capstone-opt4/scripts/tls_gateway.py --log /opt/rss-capstone-opt4/demo/tls-gateway.jsonl > /opt/rss-capstone-opt4/demo/tls-gw.log 2>&1 & echo $! > /opt/rss-capstone-opt4/demo/tls-gw.pid'
mininet-wifi> sta2 ss -ltnu
```

## 4. Task 2: confidentiality (marker method)
```bash
# D: radio interface up, capture 802.11 data frames
sudo ip link set hwsim0 up
sudo sh -c 'tcpdump -i hwsim0 -n -s 0 -U -w /opt/rss-capstone-opt4/demo/radio.pcap type data > /dev/null 2>&1 & echo $! > /opt/rss-capstone-opt4/demo/radio.pid'
```
```
# B: 5 plaintext control readings, then 5 TLS readings
mininet-wifi> sta1 python3 /opt/sdwn-lab/scripts/iot_sender.py --device RSS_OPT4_PLAIN_CTRL --count 5 --interval 0.4 --temp 22
mininet-wifi> sta1 python3 /opt/rss-capstone-opt4/scripts/tls_sensor.py --device RSS_OPT4_TLS_SECRET --count 5 --interval 0.4 --temp 22
```
```bash
# D: stop the capture, convert to text, count packets and markers (expected: >0, 10, 0)
sudo kill -INT $(cat /opt/rss-capstone-opt4/demo/radio.pid); sleep 1
sudo tcpdump -r /opt/rss-capstone-opt4/demo/radio.pcap -n -A 2>/dev/null > /tmp/demo-radio.txt; grep -c IP /tmp/demo-radio.txt
grep -a -c RSS_OPT4_PLAIN_CTRL /tmp/demo-radio.txt
grep -a -c RSS_OPT4_TLS_SECRET /tmp/demo-radio.txt
# D: the gateway decrypted the TLS readings
jq -c 'select(.device) | {device, seq, temp_c, tls_version}' /opt/rss-capstone-opt4/demo/tls-gateway.jsonl
```

## 5. Tasks 3 and 5: sizes and padding
```
# B: capture in the gateway, then 5 TLS readings at 22, 85, 104.5 °C and 104.5 °C padded to 128 B
mininet-wifi> sta2 sh -c 'tcpdump -i sta2-wlan0 -n -s 0 -U -w /opt/rss-capstone-opt4/demo/sizes.pcap tcp port 8883 > /dev/null 2>&1 & echo $! > /opt/rss-capstone-opt4/demo/sizes.pid'
mininet-wifi> sta1 python3 /opt/rss-capstone-opt4/scripts/tls_sensor.py --device sensor-A --count 5 --interval 0.2 --temp 22
mininet-wifi> sta1 python3 /opt/rss-capstone-opt4/scripts/tls_sensor.py --device sensor-A --count 5 --interval 0.2 --temp 85
mininet-wifi> sta1 python3 /opt/rss-capstone-opt4/scripts/tls_sensor.py --device sensor-A --count 5 --interval 0.2 --temp 104.5
mininet-wifi> sta1 python3 /opt/rss-capstone-opt4/scripts/tls_sensor.py --device sensor-A --count 5 --interval 0.2 --temp 104.5 --pad 128
```
```bash
# D: stop the capture, list the data segment sizes sent by sta1
sudo kill -INT $(cat /opt/rss-capstone-opt4/demo/sizes.pid); sleep 1
sudo tcpdump -r /opt/rss-capstone-opt4/demo/sizes.pcap -n 'src 10.0.0.1' 2>/dev/null | grep -o 'length [1-9][0-9]*' | uniq -c
```

## 6. Task 4: what the IDS still sees
```bash
# D: alerts per SID (run after each burst, ~5 s later)
sudo jq -r 'select(.event_type=="alert") | .alert.signature_id' /var/log/suricata-sdwn/eve.json | sort | uniq -c
```
```
# B: before the change, UDP burst of Lab 3 step 4.7
mininet-wifi> sta1 python3 /opt/sdwn-lab/scripts/iot_sender.py --device sensor-A --count 70 --interval 0.015 --temp 85
```
```bash
# D: alerts, then the Suricata type of SID 1000004 (ip_only) and 1000040 (pkt)
sudo jq -r 'select(.event_type=="alert") | .alert.signature_id' /var/log/suricata-sdwn/eve.json | sort | uniq -c
sudo mkdir -p /tmp/opt4-ea; sudo suricata --engine-analysis -c /opt/sdwn-lab/config/suricata.yaml -S /opt/rss-capstone-opt4/state/combined.rules -l /tmp/opt4-ea >/dev/null 2>&1; sudo jq -c 'select(.id==1000004 or .id==1000040) | {id, type}' /tmp/opt4-ea/rules.json
```
```
# B: after the change, the same burst over TLS (~10 s after the previous burst)
mininet-wifi> sta1 python3 /opt/rss-capstone-opt4/scripts/tls_sensor.py --device sensor-A --count 70 --interval 0.015 --temp 85
```
```bash
# D
sudo jq -r 'select(.event_type=="alert") | .alert.signature_id' /var/log/suricata-sdwn/eve.json | sort | uniq -c
```
```
# B: healthy sensor sta3 over TLS (~10 s later)
mininet-wifi> sta3 python3 /opt/rss-capstone-opt4/scripts/tls_sensor.py --device sensor-B --count 5 --interval 0.4 --temp 24
```
```bash
# D
sudo jq -r 'select(.event_type=="alert") | .alert.signature_id' /var/log/suricata-sdwn/eve.json | sort | uniq -c
```

## 7. Full results (from the experiment scripts, section 9)
```bash
# D
column -t -s $'\t' /opt/rss-capstone-opt4/data/e3_ids/ids_steps.tsv
sed -n '/Table C1/,$p' /opt/rss-capstone-opt4/data/e2_e4_metadata/tables.md
xdg-open /opt/rss-capstone-opt4/data/e2_e4_metadata/plot_sizes.png; xdg-open /opt/rss-capstone-opt4/data/e2_e4_metadata/plot_timing.png
cat /opt/rss-capstone-opt4/data/e5_tls12_vs_13/table_tls_versions.txt
```

## 8. Clean-up (Lab 3 4.end order)
```
# B: stop both gateways while sta2 still exists
mininet-wifi> sta2 sh -c 'kill $(cat /opt/rss-capstone-opt4/demo/udp-gw.pid) $(cat /opt/rss-capstone-opt4/demo/tls-gw.pid)'
```
Then: C `Ctrl+C` (Suricata), B `exit`, A `Ctrl+C` (POX).
```bash
# D
sudo ip link del mon-ovs 2>/dev/null || true
sudo mn -c
sudo ovs-vsctl show
```

## 9. Experiment scripts that produced `evidence/`
Each script starts and cleans up its own lab; results go to `/opt/rss-capstone-opt4/data/<experiment>/` (copied here as `evidence/`).
```bash
sudo bash /opt/rss-capstone-opt4/scripts/e1_confidentiality.sh       # Task 2
sudo bash /opt/rss-capstone-opt4/scripts/e2_e4_metadata_padding.sh   # Tasks 3 and 5
sudo bash /opt/rss-capstone-opt4/scripts/e3_ids.sh                   # Task 4
sudo bash /opt/rss-capstone-opt4/scripts/e5_tls12_vs_13.sh           # stretch goal
```
