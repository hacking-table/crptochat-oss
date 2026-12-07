"""ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381, suite 0x03).

A verifiable random function: whoever holds the secret key computes, for any
input, an output that looks random and a proof; anyone with the public key
checks that the output is the right one for that input, and nobody else can
compute it. The key log uses it so its entries carry VRF(nick) instead of the
nick (docs/adr/0001-transparencia-de-chaves.md, phase 5b): reading the log does
not give out the list of registered nicks, and whoever asks about a nick gets
the proof that the entry they are shown is the one of that nick.

The Python standard library and ``cryptography`` do not expose point
arithmetic on edwards25519, so it is written here, following RFC 8032 (extended
coordinates) and checked against the test vectors of RFC 9381, Appendix B.3.

About timing: Python integers are not constant time. Proving uses the secret
scalar, so the server computes each proof once and keeps it (see server.py);
verifying uses only public values. Leaking the VRF key would let someone
compute VRF(nick) for any guess, that is, test whether a nick is registered
(which ``whois`` already answers): it does not let anyone forge an entry or a
key, which stay protected by the log's signature and the Merkle tree.
"""

from __future__ import annotations

import hashlib

P = 2 ** 255 - 19
Q = 2 ** 252 + 27742317777372353535851937790883648493   # order of the base point
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

SUITE = b"\x03"
PROOF_LEN = 80          # Gamma (32) | c (16) | s (32)
OUTPUT_LEN = 64

# a point is (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z
IDENTITY = (0, 1, 1, 0)


def _add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(scalar: int, point):
    """scalar * point, double-and-add over a fixed number of bits."""
    result, addend = IDENTITY, point
    for i in range(256):
        if scalar >> i & 1:
            result = _add(result, addend)
        else:
            _add(result, addend)        # same work either way (Python is not constant time; see above)
        addend = _add(addend, addend)
    return result


def _equal(p1, p2) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    if x & 1 != sign:
        x = P - x
    return x


def decode_point(data: bytes):
    """RFC 8032, 5.1.3; None if the string is not a point on the curve."""
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def encode_point(point) -> bytes:
    x, y, z, _ = point
    zi = pow(z, P - 2, P)
    x, y = x * zi % P, y * zi % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


B = decode_point(bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666"))


def _sha512(*parts: bytes) -> bytes:
    return hashlib.sha512(b"".join(parts)).digest()


def secret_scalar(seed: bytes) -> int:
    """RFC 8032, 5.1.5: the secret scalar of a 32-byte Ed25519 seed."""
    h = bytearray(_sha512(seed)[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return int.from_bytes(h, "little")


def public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("a chave do VRF tem 32 bytes")
    return encode_point(_mul(secret_scalar(seed), B))


def _encode_to_curve(pk: bytes, alpha: bytes):
    for ctr in range(256):
        h = _sha512(SUITE, b"\x01", pk, alpha, bytes([ctr]), b"\x00")
        point = decode_point(h[:32])
        if point is not None:
            point = _mul(8, point)
            if not _equal(point, IDENTITY):
                return point
    raise ValueError("encode_to_curve não achou um ponto")    # probability about 2**-256


def _challenge(*points) -> int:
    data = _sha512(SUITE, b"\x02", *(encode_point(p) for p in points), b"\x00")
    return int.from_bytes(data[:16], "little")


def prove(seed: bytes, alpha: bytes) -> bytes:
    """The 80-byte proof that ``proof_to_hash(proof)`` is VRF(alpha) under this key."""
    x = secret_scalar(seed)
    y = _mul(x, B)
    pk = encode_point(y)
    h = _encode_to_curve(pk, alpha)
    gamma = _mul(x, h)
    k = int.from_bytes(_sha512(_sha512(seed)[32:], encode_point(h)), "little") % Q
    c = _challenge(y, h, gamma, _mul(k, B), _mul(k, h))
    s = (k + c * x) % Q
    return encode_point(gamma) + c.to_bytes(16, "little") + s.to_bytes(32, "little")


def _decode_proof(proof: bytes):
    if not isinstance(proof, (bytes, bytearray)) or len(proof) != PROOF_LEN:
        return None
    gamma = decode_point(bytes(proof[:32]))
    c = int.from_bytes(proof[32:48], "little")
    s = int.from_bytes(proof[48:], "little")
    if gamma is None or s >= Q:
        return None
    return gamma, c, s


def proof_to_hash(proof: bytes) -> bytes:
    """The VRF output of a proof (run it only on a proof that verify accepted)."""
    decoded = _decode_proof(proof)
    if decoded is None:
        raise ValueError("prova de VRF inválida")
    return _sha512(SUITE, b"\x03", encode_point(_mul(8, decoded[0])), b"\x00")


def verify(pk: bytes, alpha: bytes, proof: bytes) -> bytes | None:
    """The VRF output if ``proof`` is valid for ``alpha`` under ``pk``, else None.
    The key is validated (a small-order key is refused)."""
    y = decode_point(pk) if isinstance(pk, (bytes, bytearray)) else None
    if y is None or _equal(_mul(8, y), IDENTITY):
        return None
    decoded = _decode_proof(proof)
    if decoded is None:
        return None
    gamma, c, s = decoded
    h = _encode_to_curve(bytes(pk), alpha)
    neg = (Q - c) % Q              # -c (mod q) on the prime-order subgroup
    u = _add(_mul(s, B), _mul(neg, y))
    v = _add(_mul(s, h), _mul(neg, gamma))
    if _challenge(y, h, gamma, u, v) != c:
        return None
    return proof_to_hash(proof)
