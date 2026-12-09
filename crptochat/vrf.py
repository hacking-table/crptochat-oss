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

About speed: a client checks one proof per contact, so verify has to be cheap.
It takes the fast, variable-time road (public values only): a double-scalar
wNAF for s*H - c*Gamma, and tables kept per point for the base point and the
pinned VRF key, so s*B - c*Y needs no doubling at all. The secret scalars of
prove go through _mul, a fixed 4-bit window that does the same operations for
every scalar.
"""

from __future__ import annotations

import functools
import hashlib

P = 2 ** 255 - 19
Q = 2 ** 252 + 27742317777372353535851937790883648493   # order of the base point
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

SUITE = b"\x03"
PROOF_LEN = 80          # Gamma (32) | c (16) | s (32)
OUTPUT_LEN = 64

# a point is (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z (extended coordinates:
# no field inversion until a point is encoded)
IDENTITY = (0, 1, 1, 0)
D2 = 2 * D % P


def _add(p1, p2):
    """p1 + p2 (add-2008-hwcd-3; complete on edwards25519, so it also adds a point to itself)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * t2 % P * D2 % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _double(point):
    """2 * point (dbl-2008-hwcd with a = -1): cheaper than _add(point, point)."""
    x, y, z, _ = point
    a = x * x % P
    b = y * y % P
    c = 2 * z * z % P
    e = ((x + y) * (x + y) - a - b) % P
    g = b - a
    f = g - c
    h = -a - b
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _neg(point):
    x, y, z, t = point
    return (-x % P, y, z, -t % P)


def _mul8(point):
    """8 * point (the cofactor), three doublings."""
    return _double(_double(_double(point)))


def _mul(scalar: int, point):
    """scalar * point for 0 <= scalar < 2**256, with a fixed 4-bit window: the
    same 256 doublings and 64 additions whatever the scalar (the secret ones
    of prove go through here; Python is not constant time, see above)."""
    table = [IDENTITY, point]
    for _ in range(14):
        table.append(_add(table[-1], point))
    result = IDENTITY
    for shift in range(252, -4, -4):
        result = _double(_double(_double(_double(result))))
        result = _add(result, table[scalar >> shift & 15])
    return result


def _naf(scalar: int, width: int) -> list[int]:
    """The width-w NAF of scalar, least significant digit first: odd digits
    in (-2**(w-1), 2**(w-1)), at most one nonzero digit in any w in a row."""
    digits = []
    full, half = 1 << width, 1 << (width - 1)
    while scalar:
        if scalar & 1:
            digit = scalar & (full - 1)
            if digit >= half:
                digit -= full
            scalar -= digit
        else:
            digit = 0
        digits.append(digit)
        scalar >>= 1
    return digits


def _odd_multiples(point, width: int):
    """[P, 3P, 5P, ...] up to (2**(w-1) - 1) P, and the same negated."""
    double = _double(point)
    table = [point]
    for _ in range((1 << (width - 2)) - 1):
        table.append(_add(table[-1], double))
    return table, [_neg(q) for q in table]


def _mul_public(*terms):
    """sum of scalar_i * point_i, each term (scalar, (table, negated)) from
    _odd_multiples. Variable time (wNAF, shared doublings): only for public
    scalars and points, that is, for verify."""
    nafs = [(_naf(scalar, _width(tables)), tables) for scalar, tables in terms]
    result, started = IDENTITY, False
    for i in range(max(len(naf) for naf, _ in nafs) - 1, -1, -1):
        if started:
            result = _double(result)
        for naf, (table, negated) in nafs:
            if i < len(naf) and naf[i]:
                digit = naf[i]
                result = _add(result, table[digit >> 1] if digit > 0 else negated[-digit >> 1])
                started = True
    return result


def _width(tables) -> int:
    return len(tables[0]).bit_length() + 1


def _fixed_table(point):
    """Rows i = 0..63 of [j * 16**i * point for j = 1..15]: with them, a scalar
    times this point takes at most 64 additions and no doubling. Worth it only
    for a point used again and again (the base point, the pinned VRF key)."""
    rows = []
    for _ in range(64):
        row = [point]
        for _ in range(14):
            row.append(_add(row[-1], point))
        rows.append(row)
        point = _double(row[7])          # 16 * point
    return rows


def _mul_fixed(scalar: int, rows):
    """scalar * point for 0 <= scalar < 2**256, rows from _fixed_table(point).
    Variable time: only for public scalars."""
    result = IDENTITY
    for row in rows:
        digit = scalar & 15
        if digit:
            result = _add(result, row[digit - 1])
        scalar >>= 4
    return result


def _equal(p1, p2) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _recover_x(y: int, sign: int) -> int | None:
    """RFC 8032, 5.1.3: one exponentiation for the inverse and the square root together."""
    if y >= P:
        return None
    u = (y * y - 1) % P
    v = (D * y * y + 1) % P            # never 0: -1/d is not a square
    v3 = v * v % P * v % P
    x = u * v3 % P * pow(u * v3 % P * v3 % P * v % P, (P - 5) // 8, P) % P
    vx2 = v * x * x % P
    if vx2 != u:
        if vx2 != -u % P:
            return None
        x = x * SQRT_M1 % P
    if x == 0 and sign:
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


def _encode_all(points) -> list[bytes]:
    """encode_point of each point, with a single field inversion for all of
    them (Montgomery's trick)."""
    prefix, acc = [], 1
    for _, _, z, _ in points:
        prefix.append(acc)
        acc = acc * z % P
    inv = pow(acc, P - 2, P)
    out = [b""] * len(points)
    for i in range(len(points) - 1, -1, -1):
        x, y, z, _ = points[i]
        zi = inv * prefix[i] % P
        inv = inv * z % P
        x, y = x * zi % P, y * zi % P
        out[i] = (y | (x & 1) << 255).to_bytes(32, "little")
    return out


B = decode_point(bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666"))


@functools.lru_cache(maxsize=1)
def _base_table():
    return _fixed_table(B)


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
            point = _mul8(point)
            if not _equal(point, IDENTITY):
                return point
    raise ValueError("encode_to_curve não achou um ponto")    # probability about 2**-256


def _challenge(*points) -> int:
    return _challenge_of(_encode_all(points))


def _challenge_of(encoded) -> int:
    data = _sha512(SUITE, b"\x02", *encoded, b"\x00")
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
    return _sha512(SUITE, b"\x03", encode_point(_mul8(decoded[0])), b"\x00")


@functools.lru_cache(maxsize=16)
def _public_key_point(pk: bytes):
    """The point of a VRF public key and its _fixed_table, or None if it is not
    a point or has small order. Cached: a client checks every proof against the
    same pinned key."""
    y = decode_point(pk)
    if y is None or _equal(_mul8(y), IDENTITY):
        return None
    return y, _fixed_table(y)


def verify(pk: bytes, alpha: bytes, proof: bytes) -> bytes | None:
    """The VRF output if ``proof`` is valid for ``alpha`` under ``pk``, else None.
    The key is validated (a small-order key is refused)."""
    key = _public_key_point(bytes(pk)) if isinstance(pk, (bytes, bytearray)) else None
    if key is None:
        return None
    y, y_rows = key
    decoded = _decode_proof(proof)
    if decoded is None:
        return None
    gamma, c, s = decoded
    h = _encode_to_curve(bytes(pk), alpha)
    neg = (Q - c) % Q              # -c (mod q) on the prime-order subgroup
    u = _add(_mul_fixed(s, _base_table()), _mul_fixed(neg, y_rows))
    v = _mul_public((s, _odd_multiples(h, 5)), (neg, _odd_multiples(gamma, 5)))
    *encoded, output = _encode_all([y, h, gamma, u, v, _mul8(gamma)])
    if _challenge_of(encoded) != c:
        return None
    return _sha512(SUITE, b"\x03", output, b"\x00")      # proof_to_hash(proof)
