#!/usr/bin/env python3
"""Option 4 copy of sdwn-lab/scripts/iot_sender.py.

Same bounded readings, but sent over ONE certificate-verified TLS connection
(TCP) instead of UDP. Verification is never disabled: the Session 4 lab
certificate is the only trust anchor and check_hostname stays on (its SAN
names IP:10.0.0.2, the gateway).

Countermeasure switches (Task 5):
  --pad N    pad every JSON line with spaces to exactly N bytes before encryption
  --tls-max  1.2 to cap the version (stretch goal: TLS 1.2 vs 1.3)
"""
import argparse
import json
import socket
import ssl
import time

CERT = '/opt/rss-session4/state/server.crt'


def main():
    p = argparse.ArgumentParser(description='Simulated IoT sensor over TLS')
    p.add_argument('--device', required=True)
    p.add_argument('--target', default='10.0.0.2')
    p.add_argument('--port', type=int, default=8883)
    p.add_argument('--count', type=int, default=5)
    p.add_argument('--interval', type=float, default=0.4)
    p.add_argument('--temp', type=float, default=23.0)
    p.add_argument('--pad', type=int, default=0, help='fixed plaintext size per reading (0 = off)')
    p.add_argument('--tls-max', choices=['1.2', '1.3'], default='1.3')
    p.add_argument('--cafile', default=CERT)
    a = p.parse_args()
    # Same safety bounds as the original sender.
    if a.target not in ('10.0.0.2', '127.0.0.1'):
        p.error('only the lab gateway 10.0.0.2 (or local test 127.0.0.1) is allowed')
    if not 1 <= a.count <= 100 or not 0.01 <= a.interval <= 5:
        p.error('count must be 1..100 and interval 0.01..5 seconds')
    if not (0 < a.port < 65536):
        p.error('invalid TCP port')
    if a.pad and not 64 <= a.pad <= 1024:
        p.error('pad must be 64..1024 bytes')

    ctx = ssl.create_default_context(cafile=a.cafile)
    if a.tls_max == '1.2':
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((a.target, a.port), timeout=8) as raw:
        # One reading = one TLS record = one TCP segment, so sizes and timing are measurable.
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with ctx.wrap_socket(raw, server_hostname=a.target) as tls:
            print(f'TLS_VERIFIED=True TLS_VERSION={tls.version()} TLS_CIPHER={tls.cipher()[0]}', flush=True)
            for seq in range(1, a.count + 1):
                obj = {'device': a.device[:40], 'seq': seq,
                       'temp_c': a.temp, 'sent_at': round(time.time(), 6)}
                line = json.dumps(obj)
                if a.pad:
                    if len(line) + 1 > a.pad:
                        raise SystemExit(f'reading of {len(line)+1} bytes does not fit --pad {a.pad}')
                    line = line.ljust(a.pad - 1)  # gateway strips the spaces
                tls.sendall((line + '\n').encode('utf-8'))
                time.sleep(a.interval)
    print(f'SENT {a.count} TLS telemetry readings from {a.device} to {a.target}:{a.port}'
          f'{" padded to %d B" % a.pad if a.pad else ""}', flush=True)


if __name__ == '__main__':
    main()
