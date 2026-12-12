#!/usr/bin/env python3
"""Generate a canonical carl release manifest (manifest.btr wire bytes).

Format (src/manifest.zig): DOMAIN_TAG + "\n" + bencode dict with keys in
sorted order. BIP-340 x-only pubkey computed in pure python (sk*G, x coord).
"""
import hashlib, sys, time

DOMAIN = b"carl/release-manifest/v1"

# --- minimal secp256k1 ---
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

def pt_add(a, b):
    if a is None: return b
    if b is None: return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2 and (y1 + y2) % P == 0: return None
    if x1 == x2 and y1 == y2:
        l = 3 * x1 * x1 % P * pow(2 * y1, P - 2, P) % P
    else:
        l = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (l * l - x1 - x2) % P
    y3 = (l * (x1 - x3) - y1) % P
    return (x3, y3)

def pt_mul(k, pt):
    r = None
    while k:
        if k & 1: r = pt_add(r, pt)
        pt = pt_add(pt, pt)
        k >>= 1
    return r

def x_only_pk(sk: bytes) -> bytes:
    k = int.from_bytes(sk, "big")
    assert 1 <= k < N
    pub = pt_mul(k, (Gx, Gy))
    return pub[0].to_bytes(32, "big")

# --- bencode ---
def enc(v):
    if isinstance(v, int): return b"i" + str(v).encode() + b"e"
    if isinstance(v, str): v = v.encode()
    if isinstance(v, bytes): return str(len(v)).encode() + b":" + v
    if isinstance(v, list): return b"l" + b"".join(enc(x) for x in v) + b"e"
    if isinstance(v, dict):
        keys = sorted(v.keys())
        out = b"d"
        for k in keys: out += enc(k.encode()) + enc(v[k])
        return out + b"e"
    raise TypeError(v)

def main():
    sk_hex, torrent_path, payload_path, entry_path, out_path = sys.argv[1:6]
    sk = bytes.fromhex(sk_hex)
    torrent = open(torrent_path, "rb").read()
    payload = open(payload_path, "rb").read()
    tdh = hashlib.sha256(torrent).digest()
    sha = hashlib.sha256(payload).digest()
    pk = x_only_pk(sk)
    rev = "0" * 40  # fixture: synthetic immutable revision id
    now = int(time.time())
    m = {
        "version": 1,
        "provider": "carl-fleet-e2e",
        "repo_id": "fixture/e2e-payload",
        "upstream_revision": rev,
        "published_at": now,
        "mirror_signer": pk,
        "license": "CC0-1.0",
        "redistribution": 0,  # allowed
        "entries": [{
            "path": entry_path,
            "byte_length": len(payload),
            "sha256": sha,
            "torrent_descriptor_hash": tdh,
            "digest_source": 1,  # mirror_observation
        }],
    }
    body = enc(m)
    open(out_path, "wb").write(DOMAIN + b"\n" + body)
    print("manifest written:", out_path, len(DOMAIN) + 1 + len(body), "bytes")
    print("mirror_signer:", pk.hex())
    print("torrent_descriptor_hash:", tdh.hex())
    print("payload sha256:", sha.hex())

if __name__ == "__main__":
    main()