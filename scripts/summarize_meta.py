#!/usr/bin/env python3
"""Tables and plots for E2/E4 from runs.tsv, *-radio.meta.json and tls-gateway.jsonl."""
import csv
import json
import statistics
import sys
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

run_dir = Path(sys.argv[1])
runs = list(csv.DictReader(open(run_dir / 'runs.tsv'), delimiter='\t'))
gw = [json.loads(l) for l in open(run_dir / 'tls-gateway.jsonl') if l.strip()]

rows = []
for r in runs:
    m = json.load(open(run_dir / f"{r['run']}-radio.meta.json"))
    g = json.load(open(run_dir / f"{r['run']}-gateway.meta.json"))
    t0, t1 = float(r['t_start']), float(r['t_end'])
    recs = [x for x in gw if 'latency_ms' in x and t0 <= x['ts'] <= t1 + 1 and x['src_ip'] == r['src']]
    lat = [x['latency_ms'] for x in recs]
    rows.append({
        'run': r['run'], 'temp': r['temp'], 'pad': r['pad'], 'n': int(r['count']), 'interval': r['interval'],
        'sizes': sorted(set(m['readings']['sizes'])), 'gw_sizes': sorted(set(g['readings']['sizes'])),
        'n_found': m['readings']['n_found'], 'ia_mean': m['readings']['ia_mean_s'],
        'ia_sd': m['readings']['ia_stdev_s'], 'hs': m['handshake_sizes'],
        'pkts': m['totals']['packets'], 'bytes': m['totals']['frame_bytes'],
        'dur': m['totals']['duration_s'], 'Bps': m['totals']['bytes_per_s'],
        'bytes_per_reading': round(m['totals']['frame_bytes'] / int(r['count']), 1),
        'gw_received': len(recs),
        'lat_med': round(statistics.median(lat), 3) if lat else None,
        'lat_p95': round(sorted(lat)[int(0.95 * (len(lat) - 1))], 3) if lat else None,
    })

out = []
out.append('## Table M1 - what a radio listener measures (hwsim0, first hop only; files <run>-radio.meta.json)\n')
out.append('| run | temp C | pad | readings | record sizes on radio (B) | sizes at gateway (B) | mean gap s | gap sd s | packets | frame bytes | duration s |')
out.append('|---|---|---|---|---|---|---|---|---|---|---|')
for x in rows:
    out.append(f"| {x['run']} | {x['temp']} | {x['pad']} | {x['n_found']}/{x['n']} | {x['sizes']} | {x['gw_sizes']} | "
               f"{x['ia_mean']} | {x['ia_sd']} | {x['pkts']} | {x['bytes']} | {x['dur']} |")
out.append('\nHandshake data segments before the first reading (radio): '
           + '; '.join(f"{x['run']}={x['hs']}" for x in rows))
out.append('\n## Table C1 - cost of padding (radio bytes from <run>-radio.meta.json, latency from tls-gateway.jsonl)\n')
out.append('| pair | bytes/reading unpadded | padded | overhead | bytes/s unpadded | padded | latency median ms unpadded | padded | p95 unpadded | padded |')
out.append('|---|---|---|---|---|---|---|---|---|---|')
by = {x['run']: x for x in rows}
for u in [x for x in rows if x['run'].startswith('u_')]:
    p = by.get('p_' + u['run'][2:])
    if not p:
        continue
    ov = round(100 * (p['bytes_per_reading'] - u['bytes_per_reading']) / u['bytes_per_reading'], 1)
    out.append(f"| {u['run'][2:]} | {u['bytes_per_reading']} | {p['bytes_per_reading']} | {ov}% | {u['Bps']} | {p['Bps']} | "
               f"{u['lat_med']} | {p['lat_med']} | {u['lat_p95']} | {p['lat_p95']} |")
(run_dir / 'tables.md').write_text('\n'.join(out) + '\n')
print('\n'.join(out))

# Plot 1: record sizes per run (each reading one dot), unpadded vs padded
fig, ax = plt.subplots(figsize=(9, 4))
for i, x in enumerate(rows):
    m = json.load(open(run_dir / f"{x['run']}-radio.meta.json"))
    s = m['readings']['sizes']
    ax.scatter([i] * len(s), s, s=18, alpha=.6, color='#1f6feb' if x['pad'] == '0' else '#d1242f')
ax.set_xticks(range(len(rows)), [x['run'] for x in rows], rotation=35, ha='right')
ax.set_ylabel('TCP payload per reading on radio (bytes)')
ax.set_title('TLS record sizes seen by a radio listener (blue: unpadded, red: --pad 128)')
fig.tight_layout(); fig.savefig(run_dir / 'plot_sizes.png', dpi=150)

# Plot 2: timing - time of each reading relative to the first one
fig, ax = plt.subplots(figsize=(9, 4))
for x in rows:
    if x['pad'] != '0':
        continue
    m = json.load(open(run_dir / f"{x['run']}-radio.meta.json"))
    ia = m['readings']['interarrival_s']
    t = [0]
    for d in ia:
        t.append(t[-1] + d)
    ax.plot(t, range(1, len(t) + 1), marker='.', label=x['run'])
ax.set_xlabel('seconds since first reading (radio timestamps)')
ax.set_ylabel('readings seen')
ax.set_title('Timing and count leak: noisy sensor vs healthy sensors (unpadded runs)')
ax.legend(); fig.tight_layout(); fig.savefig(run_dir / 'plot_timing.png', dpi=150)
print('plots:', run_dir / 'plot_sizes.png', run_dir / 'plot_timing.png')
