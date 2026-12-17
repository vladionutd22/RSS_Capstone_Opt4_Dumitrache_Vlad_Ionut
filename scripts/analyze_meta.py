#!/usr/bin/env python3
"""Metadata a listener can measure without decrypting (Task 3 / Task 5).

Reads one capture with tcpdump and keeps only the sensor's segments to the
gateway. For the radio capture (hwsim0) only the FIRST hop is kept
(sta -> AP, the 802.11 frame whose header reads 'BSSID:.. SA:<sta MAC> DA:..'),
so each segment is counted once. Retransmissions are removed by TCP sequence.

Prints one JSON object:
  readings   sizes (TCP payload bytes) and inter-arrival times of the last N data
             segments = the N readings (the handshake comes first)
  handshake  sizes of the data segments before them (ClientHello, Finished)
  totals     all frames sensor -> gateway on the port: packets, bytes, duration
"""
import argparse
import json
import re
import statistics
import subprocess

LINE = re.compile(r'^(?P<t>\d+\.\d+) .*?(?:length (?P<frame>\d+): )?'
                  r'(?P<src>\d+\.\d+\.\d+\.\d+)\.(?P<sport>\d+) > (?P<dst>\d+\.\d+\.\d+\.\d+)\.(?P<dport>\d+): '
                  r'(?P<rest>.*)$')
SEQ = re.compile(r'seq (\d+):(\d+)')
PLEN = re.compile(r'length (\d+)$')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('pcap')
    p.add_argument('--src', default='10.0.0.1')
    p.add_argument('--src-mac', default='00:00:00:00:00:01')
    p.add_argument('--port', type=int, default=8883)
    p.add_argument('--n', type=int, required=True, help='readings sent in this run')
    p.add_argument('--radio', action='store_true')
    p.add_argument('--label', default='')
    a = p.parse_args()

    cmd = ['tcpdump', '-r', a.pcap, '-n', '-tt'] + (['-e'] if a.radio else [])
    out = subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()
    # hop 1 (ToDS) prints 'BSSID:<ap> SA:<sta> DA:<dst>'; hop 2 (FromDS) prints
    # 'DA:<dst> BSSID:<ap> SA:<sta>' and has no 'DA:' after SA, so it is excluded.
    first_hop = f'BSSID:02:00:00:00:00:10 SA:{a.src_mac} DA:'
    pkts, data, seen = [], [], set()
    for line in out:
        if a.radio and first_hop not in line:
            continue
        m = LINE.match(line)
        if not m or m['src'] != a.src or int(m['dport']) != a.port:
            continue
        t = float(m['t'])
        plen = int(PLEN.search(m['rest']).group(1)) if PLEN.search(m['rest']) else 0
        frame = int(m['frame']) if m['frame'] else plen + 52  # IP+TCP(ts) header when no link length
        pkts.append((t, frame))
        s = SEQ.search(m['rest'])
        if plen and s and s.groups() not in seen:
            seen.add(s.groups())
            data.append((t, plen))
    readings, handshake = data[-a.n:], data[:-a.n]
    sizes = [s for _, s in readings]
    ia = [round(readings[i][0] - readings[i - 1][0], 6) for i in range(1, len(readings))]
    dur = (pkts[-1][0] - pkts[0][0]) if len(pkts) > 1 else 0
    res = {
        'label': a.label, 'pcap': a.pcap, 'radio_first_hop_only': a.radio,
        'readings': {'n_found': len(readings), 'sizes': sizes,
                     'size_min': min(sizes, default=0), 'size_max': max(sizes, default=0),
                     'interarrival_s': ia,
                     'ia_mean_s': round(statistics.mean(ia), 4) if ia else None,
                     'ia_stdev_s': round(statistics.pstdev(ia), 4) if ia else None},
        'handshake_sizes': [s for _, s in handshake],
        'totals': {'packets': len(pkts), 'frame_bytes': sum(f for _, f in pkts),
                   'payload_bytes': sum(s for _, s in data), 'duration_s': round(dur, 4),
                   'bytes_per_s': round(sum(f for _, f in pkts) / dur, 1) if dur else None},
    }
    print(json.dumps(res))


if __name__ == '__main__':
    main()
