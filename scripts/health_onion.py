#!/usr/bin/env python3
"""Ephemeral worker-health onion for the offer-liveness E2E.

Serves a tiny HTTP health endpoint on 127.0.0.1:HP and publishes it as a Tor
v3 onion (ADD_ONION onion:80 -> 127.0.0.1:HP), exactly the control-port path
used by onion_mock_relay.py. Prints `ONION <addr>.onion` once ready, then
stays alive (the ephemeral onion lives only as long as the control socket).

The health handler returns 200 "ok" normally, and 500 once the flag file
FLAG exists — so the E2E can drive a live worker from alive -> dead WITHOUT
tearing down the onion (a genuine "worker down" verdict: check ran, proxy up,
backend unhealthy). Env overrides: HP, TOR_CONTROL_HOST, TOR_CONTROL_PORT,
TOR_COOKIE, FLAG.
"""
import binascii
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HP = int(os.environ.get("HP", "18911"))
CONTROL = (os.environ.get("TOR_CONTROL_HOST", "127.0.0.1"),
           int(os.environ.get("TOR_CONTROL_PORT", "9051")))
COOKIE = os.environ.get("TOR_COOKIE", "/var/lib/tor/control_auth_cookie")
FLAG = os.environ.get("FLAG", "/tmp/carl_health_down.flag")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        down = os.path.exists(FLAG)
        code = 500 if down else 200
        body = b"down" if down else b"ok"
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def add_onion(port):
    with open(COOKIE, "rb") as fh:
        cookie = binascii.hexlify(fh.read()).decode()
    s = socket.create_connection(CONTROL)
    f = s.makefile("rw")

    def cmd(c):
        f.write(c + "\r\n")
        f.flush()
        out = []
        while True:
            line = f.readline().rstrip("\r\n")
            out.append(line)
            if len(line) >= 4 and line[3] == " ":
                break
        return out

    cmd("AUTHENTICATE " + cookie)
    res = cmd("ADD_ONION NEW:ED25519-V3 Port=80,127.0.0.1:%d" % port)
    onion = None
    for line in res:
        if "ServiceID=" in line:
            onion = line.split("ServiceID=")[1].split()[0]
    return onion, s  # keep s open: onion dies with the connection


def main():
    srv = HTTPServer(("127.0.0.1", HP), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    onion, ctrl = add_onion(HP)
    if not onion:
        raise SystemExit("ADD_ONION failed")
    print("ONION %s.onion" % onion, flush=True)
    # Hold the control socket + health server alive until killed.
    threading.Event().wait()


if __name__ == "__main__":
    main()