#!/usr/bin/env python3
"""Option 4 copy of sdwn-lab/scripts/iot_gateway.py.

Receives the same JSON readings over TLS/TCP (one JSON object per line) instead
of UDP, with the Session 4 certificate/key. Writes the same JSONL record as the
original gateway, plus fields for the overhead measurement:
  wire_bytes  plaintext bytes of the line (before padding removal)
  latency_ms  gateway receive time - sensor sent_at (stations share one clock)
  tls_version negotiated version
"""
import argparse
import json
import signal
import socket
import ssl
import threading
import time
from pathlib import Path

STATE = '/opt/rss-session4/state'
RUNNING = True
MAX_LINE = 4096


def shutdown(_signal, _frame):
    global RUNNING
    RUNNING = False


def parse(raw, src, t, tls_version):
    try:
        payload = json.loads(raw.decode('utf-8').strip())
        device = str(payload['device'])[:40]
        temp = float(payload['temp_c'])
        seq = int(payload['seq'])
        if not (-50 <= temp <= 150):
            raise ValueError('temperature outside accepted input range')
        rec = {'ts': round(t, 6), 'src_ip': src, 'device': device, 'seq': seq,
               'temp_c': temp, 'application_anomaly': bool(temp >= 70),
               'wire_bytes': len(raw), 'tls_version': tls_version}
        if 'sent_at' in payload:
            rec['latency_ms'] = round((t - float(payload['sent_at'])) * 1000, 3)
        return rec
    except (KeyError, UnicodeError, ValueError, TypeError, json.JSONDecodeError) as exc:
        return {'ts': round(t, 6), 'src_ip': src, 'error': f'invalid telemetry: {type(exc).__name__}'}


def main():
    p = argparse.ArgumentParser(description='Classroom TLS telemetry receiver')
    p.add_argument('--bind', default='10.0.0.2')
    p.add_argument('--port', type=int, default=8883)
    p.add_argument('--log', default='/opt/rss-capstone-opt4/state/tls-gateway.jsonl')
    p.add_argument('--cert', default=f'{STATE}/server.crt')
    p.add_argument('--key', default=f'{STATE}/server.key')
    a = p.parse_args()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    Path(a.log).parent.mkdir(parents=True, exist_ok=True)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=a.cert, keyfile=a.key)
    lock = threading.Lock()
    log = open(a.log, 'a', encoding='utf-8', buffering=1)
    count = [0]

    def write(rec):
        with lock:
            count[0] += 1
            log.write(json.dumps(rec, sort_keys=True) + '\n')
            if count[0] <= 6 or count[0] % 20 == 0:
                print(json.dumps(rec, sort_keys=True), flush=True)

    def handle(conn, addr):
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(15)
                version = tls.version()
                reader = tls.makefile('rb')
                while RUNNING:
                    raw = reader.readline(MAX_LINE + 1)
                    if not raw:
                        break
                    t = time.time()
                    if len(raw) > MAX_LINE:
                        write({'ts': round(t, 6), 'src_ip': addr[0], 'error': 'line too long'})
                        break
                    write(parse(raw, addr[0], t, version))
        except (ssl.SSLError, OSError) as exc:
            write({'ts': round(time.time(), 6), 'src_ip': addr[0],
                   'error': f'tls: {type(exc).__name__}: {exc}'})

    with socket.create_server((a.bind, a.port)) as srv:
        srv.settimeout(1.0)
        print(f'TLS GATEWAY READY on {a.bind}:{a.port}', flush=True)
        while RUNNING:
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn, addr), daemon=True).start()
    log.close()
    print('TLS GATEWAY STOPPED', flush=True)


if __name__ == '__main__':
    main()
