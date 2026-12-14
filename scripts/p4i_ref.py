#!/usr/bin/env python3
"""p4i_ref.py — independent p4i/v2 reference implementation (stdlib only).

Deliberately shares NO code with qwencoin's WeightSha256Engine or carl's Zig
code: SHA-256 comes from hashlib, BIP-340 from a pure-python secp256k1
implementation, canonical JSON from the stdlib json module. Agreement between
this script and carl (Zig) is therefore real cross-implementation evidence
for the Pay4VerifiableInference commit/reveal interop, not a tautology.

Canonical wire format (the p4i/v2 protocol):

  commitment C_i = SHA256("p4i/v2/commit|" || job_id_utf8 || pk[32] || salt[32]
                          || output_sha256[32] || logprob_root[32])
  salt         = SHA256("p4i/v2/salt|" || job_id_utf8 || pk[32] || entropy[32])
                 (retry with "|retry" appended if the digest is all-zero)
  output digest= SHA256(output_bytes)
  logprob root = Merkle over leaves SHA256("p4i/v2/lp-leaf|" || >Iq(idx, milli_nats)),
                 nodes SHA256("p4i/v2/lp-node|" || left || right) with the last
                 node duplicated when the level is odd; empty -> SHA256("p4i/v2/lp-empty|")
  commit env   = BIP-340 sign over
                 "p4i/v2/commit-env|" || SHA256(canonical_json({v,op,job_id,pubkey,
                 commitment,bond_sats,block_height}))
  reveal env   = BIP-340 sign over
                 "p4i/v2/reveal-env|" || SHA256(canonical_json({v,op,job_id,pubkey,salt,
                 output_sha256,logprob_root,block_height}))
  receipt hash = SHA256("p4i/v2/settle-receipt|" || canonical_json(body_dict))
  canonical_json = json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)

Commands:
  selftest                BIP-340 + SHA-256 self-test (official vectors)
  vectors                 emit cross-language test vectors as JSON (for carl unit tests)
  verify-envelope FILE    verify a commit/reveal envelope JSON (sig + body)
  make-envelope ...       make a python-signed envelope JSON (Zig must verify it)
  verify-receipt FILE     recompute receipt_sha256 over a receipt JSON body
"""
import hashlib
import json
import struct
import sys

# ---------------------------------------------------------------- secp256k1 / BIP-340

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _pt_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1) * pow(2 * y1, _P - 2, _P) % _P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % _P, _P - 2, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _pt_mul(k, point=_G):
    acc, addend, scalar = None, point, k % _N
    while scalar > 0:
        if scalar & 1:
            acc = _pt_add(acc, addend)
        addend = _pt_add(addend, addend)
        scalar >>= 1
    return acc


def _lift_x(x):
    if x < 0 or x >= _P:
        return None
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq:
        return None
    return (x, y if (y & 1) == 0 else _P - y)


def _d_normalised(seckey: bytes):
    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 < _N):
        raise ValueError("seckey out of range")
    _, py = _pt_mul(d0)
    d = d0 if (py & 1) == 0 else (_N - d0)
    return d0, d


def xonly_pubkey(seckey: bytes) -> bytes:
    d0, _ = _d_normalised(seckey)
    px, _ = _pt_mul(d0)
    return px.to_bytes(32, "big")


def _tagged(tag: bytes, msg: bytes) -> bytes:
    th = hashlib.sha256(tag).digest()
    return hashlib.sha256(th + th + msg).digest()


def sign_schnorr(seckey: bytes, msg: bytes, aux: bytes = bytes(32)) -> bytes:
    """BIP-340 signing over an arbitrary-length message (aux defaults to zeros,
    exactly like the p4i/v2 engine's sign_schnorr with aux=None)."""
    if len(aux) != 32:
        raise ValueError("aux must be 32 bytes")
    d0, d = _d_normalised(seckey)
    pk = xonly_pubkey(seckey)
    t = d ^ int.from_bytes(_tagged(b"BIP0340/aux", aux), "big")
    k0 = int.from_bytes(_tagged(b"BIP0340/nonce", t.to_bytes(32, "big") + pk + msg), "big") % _N
    if k0 == 0:
        raise RuntimeError("degenerate nonce")
    rx, ry = _pt_mul(k0)
    k = k0 if (ry & 1) == 0 else (_N - k0)
    rx32 = rx.to_bytes(32, "big")
    e = int.from_bytes(_tagged(b"BIP0340/challenge", rx32 + pk + msg), "big") % _N
    s = (k + e * d) % _N
    return rx32 + s.to_bytes(32, "big")


def verify_schnorr(pk: bytes, sig: bytes, msg: bytes) -> bool:
    if len(pk) != 32 or len(sig) != 64:
        return False
    pt = _lift_x(int.from_bytes(pk, "big"))
    if pt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _P or s >= _N:
        return False
    e = int.from_bytes(_tagged(b"BIP0340/challenge", sig[:32] + pk + msg), "big") % _N
    rp = _pt_add(_pt_mul(s), _pt_mul((_N - e) % _N, pt))
    if rp is None or (rp[1] & 1) != 0 or rp[0] != r:
        return False
    return True


# ---------------------------------------------------------------- p4i/v2 canonical format

COMMIT_DOMAIN = b"p4i/v2/commit|"
COMMIT_ENV_TAG = b"p4i/v2/commit-env|"
REVEAL_ENV_TAG = b"p4i/v2/reveal-env|"
RECEIPT_DOMAIN_TAG = b"p4i/v2/settle-receipt|"
SALT_DOMAIN = b"p4i/v2/salt|"
LP_LEAF = b"p4i/v2/lp-leaf|"
LP_NODE = b"p4i/v2/lp-node|"
LP_EMPTY = b"p4i/v2/lp-empty|"
PROTOCOL_VERSION = "p4i/v2"


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def validate_job_id(job_id: str) -> str:
    cleaned = job_id.strip()
    if not cleaned:
        raise ValueError("INVALID_JOB_ID: empty")
    raw = cleaned.encode("utf-8")
    if len(raw) > 128 or b"\x00" in raw:
        raise ValueError("INVALID_JOB_ID")
    return cleaned


def compute_commitment(job_id: str, pk: bytes, salt: bytes, out_sha: bytes, lp_root: bytes) -> bytes:
    if len(pk) != 32 or len(salt) != 32 or len(out_sha) != 32 or len(lp_root) != 32:
        raise ValueError("fields must be 32 bytes")
    pre = COMMIT_DOMAIN + validate_job_id(job_id).encode("utf-8") + pk + salt + out_sha + lp_root
    return sha256(pre)


def derive_salt(job_id: str, pk: bytes, entropy: bytes) -> bytes:
    if len(pk) != 32 or len(entropy) != 32:
        raise ValueError("fields must be 32 bytes")
    pre = SALT_DOMAIN + validate_job_id(job_id).encode("utf-8") + pk + entropy
    salt = sha256(pre)
    if salt == bytes(32):
        salt = sha256(pre + b"|retry")
    return salt


def compute_output_sha256(output_bytes: bytes) -> bytes:
    return sha256(output_bytes)


def compute_logprob_root(milli_nats) -> bytes:
    if not milli_nats:
        return sha256(LP_EMPTY)
    level = [sha256(LP_LEAF + struct.pack(">Iq", i, v)) for i, v in enumerate(milli_nats)]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(sha256(LP_NODE + left + right))
        level = nxt
    return level[0]


def commit_body(job_id: str, pk_hex: str, commitment_hex: str, bond_sats: int, block_height: int) -> dict:
    return {
        "v": PROTOCOL_VERSION,
        "op": "commit",
        "job_id": validate_job_id(job_id),
        "pubkey": pk_hex.strip().lower(),
        "commitment": commitment_hex.strip().lower(),
        "bond_sats": bond_sats,
        "block_height": block_height,
    }


def reveal_body(job_id: str, pk_hex: str, salt_hex: str, out_hex: str, lp_hex: str, block_height: int) -> dict:
    return {
        "v": PROTOCOL_VERSION,
        "op": "reveal",
        "job_id": validate_job_id(job_id),
        "pubkey": pk_hex.strip().lower(),
        "salt": salt_hex.strip().lower(),
        "output_sha256": out_hex.strip().lower(),
        "logprob_root": lp_hex.strip().lower(),
        "block_height": block_height,
    }


def commit_signing_msg(body: dict) -> bytes:
    return COMMIT_ENV_TAG + sha256(canonical_json(body))


def reveal_signing_msg(body: dict) -> bytes:
    return REVEAL_ENV_TAG + sha256(canonical_json(body))


_COMMIT_KEYS = ("v", "op", "job_id", "pubkey", "commitment", "bond_sats", "block_height")
_REVEAL_KEYS = ("v", "op", "job_id", "pubkey", "salt", "output_sha256", "logprob_root", "block_height")


def verify_envelope(env: dict) -> bool:
    """Verify a signed commit/reveal envelope JSON produced by carl (or python).

    Signs over the exact per-op key set: extra wire fields (e.g. the salt a
    commit envelope carries for reveal-sign convenience) are ignored, and a
    missing required key fails closed.
    """
    op = env.get("op")
    if op == "commit":
        keys = _COMMIT_KEYS
    elif op == "reveal":
        keys = _REVEAL_KEYS
    else:
        return False
    try:
        body = {k: env[k] for k in keys}
    except KeyError:
        return False
    if op == "commit":
        msg = commit_signing_msg(body)
    else:
        msg = reveal_signing_msg(body)
    try:
        sig = bytes.fromhex(env["signature"])
        pk = bytes.fromhex(env["pubkey"])
    except (KeyError, ValueError):
        return False
    return verify_schnorr(pk, sig, msg)


def receipt_body_hash(receipt: dict) -> str:
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    return sha256(RECEIPT_DOMAIN_TAG + canonical_json(body)).hex()


# ---------------------------------------------------------------- self test

def selftest() -> int:
    # SHA-256 NIST checks
    assert sha256(b"") == bytes.fromhex(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert sha256(b"abc") == bytes.fromhex(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    # BIP-340 vector 0 (sign; sk=3, msg=zeros, aux=zeros) — the exact vector
    # carl's src/secp.zig pins, so both implementations agree on the curve layer.
    sk0 = (3).to_bytes(32, "big")
    pk0 = xonly_pubkey(sk0)
    assert pk0.hex() == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", pk0.hex()
    sig0 = sign_schnorr(sk0, bytes(32), bytes(32))
    assert sig0.hex() == (
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
        "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
    ), sig0.hex()
    assert verify_schnorr(pk0, sig0, bytes(32))
    # BIP-340 vector 1 (sign with non-zero aux)
    sk1 = bytes.fromhex("b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef")
    msg1 = bytes.fromhex("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89")
    aux1 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000001")
    sig1 = sign_schnorr(sk1, msg1, aux1)
    assert sig1.hex() == (
        "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de3341"
        "8906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a"
    ), sig1.hex()
    # BIP-340 verify-only vector 2
    pk2 = bytes.fromhex("dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8")
    msg2 = bytes.fromhex("7e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c")
    sig2 = bytes.fromhex(
        "5831aaeed7b44bb74e5eab94ba9d4294c49bcf2a60728d8b4c200f50dd313c1b"
        "ab745879a5ad954a72c45a91c3a51d3c7adea98d82f8481e0e1e03674a6f3fb7"
    )
    assert verify_schnorr(pk2, sig2, msg2)
    # tamper must fail
    bad = bytearray(sig2)
    bad[0] ^= 0xFF
    assert not verify_schnorr(pk2, bytes(bad), msg2)
    print("selftest: sha256 OK, BIP-340 vectors 0/1/2 OK")
    return 0


# ---------------------------------------------------------------- vectors

VECTOR_JOB_ID = "carl-p4i-interop-vector-job-0001"
VECTOR_SK_A = bytes(range(1, 33))  # 01..20 hex
VECTOR_SK_B = bytes(range(65, 97))  # 41..60 hex
VECTOR_ENTROPY = bytes([7]) * 32
VECTOR_OUTPUT = "carl p4i interop vector output — utf8 ok".encode("utf-8")
VECTOR_LOGPROBS = [-1234, 0, 5678, -90, 42]
VECTOR_BOND = 100_000
VECTOR_HEIGHT = 850_000


def build_vectors() -> dict:
    pk_a = xonly_pubkey(VECTOR_SK_A)
    pk_b = xonly_pubkey(VECTOR_SK_B)
    salt = derive_salt(VECTOR_JOB_ID, pk_a, VECTOR_ENTROPY)
    out_sha = compute_output_sha256(VECTOR_OUTPUT)
    lp_root = compute_logprob_root(VECTOR_LOGPROBS)
    commitment = compute_commitment(VECTOR_JOB_ID, pk_a, salt, out_sha, lp_root)

    cbody = commit_body(VECTOR_JOB_ID, pk_a.hex(), commitment.hex(), VECTOR_BOND, VECTOR_HEIGHT)
    cm = commit_signing_msg(cbody)
    csig = sign_schnorr(VECTOR_SK_A, cm)

    rbody = reveal_body(VECTOR_JOB_ID, pk_a.hex(), salt.hex(), out_sha.hex(), lp_root.hex(), VECTOR_HEIGHT + 10)
    rm = reveal_signing_msg(rbody)
    rsig = sign_schnorr(VECTOR_SK_A, rm)

    return {
        "protocol": PROTOCOL_VERSION,
        "job_id": VECTOR_JOB_ID,
        "sk_a": VECTOR_SK_A.hex(),
        "sk_b": VECTOR_SK_B.hex(),
        "pk_a": pk_a.hex(),
        "pk_b": pk_b.hex(),
        "entropy": VECTOR_ENTROPY.hex(),
        "output": VECTOR_OUTPUT.hex(),
        "logprobs": VECTOR_LOGPROBS,
        "bond_sats": VECTOR_BOND,
        "height": VECTOR_HEIGHT,
        "salt": salt.hex(),
        "output_sha256": out_sha.hex(),
        "logprob_root": lp_root.hex(),
        "commitment": commitment.hex(),
        "commit_body": cbody,
        "commit_msg": cm.hex(),
        "commit_sig": csig.hex(),
        "reveal_body": rbody,
        "reveal_msg": rm.hex(),
        "reveal_sig": rsig.hex(),
        "empty_lp_root": compute_logprob_root([]).hex(),
        "canonical_commit_body": canonical_json(cbody).decode(),
        "canonical_reveal_body": canonical_json(rbody).decode(),
    }


# ---------------------------------------------------------------- CLI

def _arg(flag: str, default: str = "") -> str:
    if flag in sys.argv:
        return sys.argv[sys.argv.index(flag) + 1]
    return default


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "selftest"
    if cmd == "selftest":
        return selftest()
    if cmd == "vectors":
        print(json.dumps(build_vectors(), indent=1))
        return 0
    if cmd == "verify-envelope":
        path = sys.argv[2]
        env = json.load(open(path))
        if verify_envelope(env):
            print("envelope OK op=%s job_id=%s" % (env.get("op"), env.get("job_id")))
            return 0
        print("envelope FAILED signature verification", file=sys.stderr)
        return 1
    if cmd == "make-envelope":
        op = _arg("--op")
        jid = validate_job_id(_arg("--job-id"))
        sk = bytes.fromhex(_arg("--sk"))
        height = int(_arg("--height", "0"))
        if op == "commit":
            body = commit_body(jid, _arg("--pubkey"), _arg("--commitment"), int(_arg("--bond", "1")), height)
            msg = commit_signing_msg(body)
        elif op == "reveal":
            body = reveal_body(
                jid, _arg("--pubkey"), _arg("--salt"), _arg("--output-sha256"),
                _arg("--logprob-root"), height,
            )
            msg = reveal_signing_msg(body)
        else:
            print("op must be commit|reveal", file=sys.stderr)
            return 2
        sig = sign_schnorr(sk, msg).hex()
        out = dict(body)
        out["signature"] = sig
        text = json.dumps(out, indent=1)
        out_path = _arg("--out")
        if out_path:
            open(out_path, "w").write(text + "\n")
        else:
            print(text)
        return 0
    if cmd == "verify-receipt":
        path = sys.argv[2]
        rec = json.load(open(path))
        want = rec.get("receipt_sha256")
        got = receipt_body_hash(rec)
        if want == got:
            print("receipt hash OK %s" % got)
            return 0
        print("receipt hash MISMATCH want=%s got=%s" % (want, got), file=sys.stderr)
        return 1
    print("unknown command %s" % cmd, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
