#!/usr/bin/env python3
import functools
import http.server
import json
import os
import pathlib
import signal
import threading
import urllib.request

PUBLIC = pathlib.Path(os.environ.get('NETBOOT_PUBLIC_DIR', '/mnt/netboot-state/public'))
config = json.loads((PUBLIC / 'network.json').read_text())
HOST = '127.0.0.1'
PORT = int(config['http_port'])

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/health':
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            super().do_GET()

handler = functools.partial(Handler, directory=str(PUBLIC))
server = http.server.ThreadingHTTPServer((HOST, PORT), handler)
stop = threading.Event()
received_signal = None

def shutdown(signum, frame):
    global received_signal
    received_signal = signum
    stop.set()

signal.signal(signal.SIGINT, shutdown)
signal.signal(signal.SIGTERM, shutdown)
worker = threading.Thread(target=server.serve_forever, daemon=True)
worker.start()
try:
    with urllib.request.urlopen(f'http://{HOST}:{PORT}/health', timeout=10) as response:
        if json.load(response) != {'status': 'ok'}:
            raise RuntimeError('Health check failed')
    print('[PASS] Rootless local HTTP backend running', flush=True)
    stop.wait()
finally:
    server.shutdown()
    server.server_close()
    worker.join()

if received_signal is not None:
    raise SystemExit(128 + received_signal)
