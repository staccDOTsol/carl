#!/usr/bin/env python3
"""E2E: ADD_ONION over a KEPT-OPEN control connection, then curl via .onion.

Tor removes ADD_ONION services when the creating control connection closes,
so this holds the socket open while probing the hidden service.
"""
import socket, binascii, subprocess, sys, time

COOKIE = "/mnt/c/Users/User/.tor/control_auth_cookie"
SOCKS = ("127.0.0.1", 9050)
PATH = "/health"

s = socket.create_connection(("127.0.0.1", 9051), timeout=15)
f = s.makefile("rwb")
s.settimeout(3)

def cmd(c, wait=0.5):
    f.write(c.encode() + b"\r\n"); f.flush()
    time.sleep(wait)
    data = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk: break
            data += chunk
            if b"\r\n\r\n" in data or data.count(b"\r\n") >= 2 and not chunk:
                break
    except socket.timeout:
        pass
    return data.decode(errors="replace")

cookie = open(COOKIE, "rb").read().strip()
auth = cmd("AUTHENTICATE " + binascii.hexlify(cookie).decode())
assert auth.startswith("250"), auth
print("auth ok", flush=True)

resp = cmd("ADD_ONION NEW:ED25519-V3 Port=80,127.0.0.1:8317", wait=1.0)
print(resp.strip(), flush=True)
svc = None
for line in resp.splitlines():
    if line.startswith("250-ServiceID=") or line.startswith("250+ServiceID="):
        svc = line.split("=", 1)[1]
assert svc, "no ServiceID"
onion = svc + ".onion"
print("ONION:", onion, flush=True)

ok = False
deadline = time.time() + 240
attempt = 0
while time.time() < deadline and not ok:
    attempt += 1
    r = subprocess.run(
        ["curl", "-s", "--max-time", "30", "--socks5-hostname",
         f"{SOCKS[0]}:{SOCKS[1]}", f"http://{onion}{PATH}"],
        capture_output=True, text=True)
    out = r.stdout.strip()
    if out:
        print(f"attempt {attempt}: {out}", flush=True)
        ok = True
    else:
        print(f"attempt {attempt}: not yet ({r.stderr.strip()[:80]})", flush=True)
        time.sleep(10)

if not ok:
    print("TIMEOUT: onion service never resolved", flush=True)
    sys.exit(1)

# extra endpoints through the onion for completeness
for p in ["/manifest.json", "/descriptors"]:
    r = subprocess.run(
        ["curl", "-s", "--max-time", "30", "--socks5-hostname",
         f"{SOCKS[0]}:{SOCKS[1]}", f"http://{onion}{p}"],
        capture_output=True, text=True)
    print(f"GET {p}: {r.stdout[:120]}", flush=True)

print("DEL_ONION", cmd(f"DEL_ONION {svc}", wait=0.3).strip(), flush=True)
cmd("QUIT")
s.close()
print("E2E_ONION_OK", flush=True)