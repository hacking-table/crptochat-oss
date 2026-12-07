"""Key transparency (docs/adr/0001-transparencia-de-chaves.md).

An append-only, public log of the bindings ``nick -> identity key``, as a
Merkle tree in the format of Certificate Transparency (RFC 9162, section 2.1):
SHA-256, leaves prefixed with 0x00 and inner nodes with 0x01. The server signs
the head of the tree (size, root, time) with an Ed25519 key of its own, so
two heads that cannot both be true are evidence anyone can check.

Nothing here is new cryptography: the tree, its proofs and their
verification follow the RFC step by step, and the signature is the same
Ed25519 used everywhere else in the project.

The first entry of a nick is the only valid one: the server never accepts
another key for a registered nick, so a second entry for the same nick is, by
itself, proof that the server misbehaved.

Two entry formats (phase 5b): ``kt1`` carries the nick in clear; ``kt2``
carries VRF(nick) instead (vrf.py), so the log does not hand out the list of
nicks. A server writes only ``kt2`` from phase 5b on; ``kt1`` entries already
published stay where they are (the log is append-only). The VRF key is
announced with a signature of the log key, so clients pin it with the log.
"""

from __future__ import annotations

import hashlib
import struct

from . import crypto

ENTRY_TAG = b"kt1"
HEAD_TAG = b"crptochat kt head v1\x00"
ENTRY_TAG_V2 = b"kt2"
VRF_KEY_TAG = b"crptochat kt vrf key v1\x00"
VRF_ALPHA_TAG = b"crptochat nick v1\x00"
INDEX_LEN = 32
COSIGN_TAG = b"crptochat kt cosign v1\x00"
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
HASH_LEN = 32
MAX_NICK = 255
DAY = 86400


# ------------------------------------------------------------------ entries

def entry(nick_lower: str, ik: bytes, created: int) -> bytes:
    """The bytes of one log entry: the binding and the day it was made (not the
    hour, which would say more than the log needs to)."""
    name = nick_lower.encode()
    if not name or len(name) > MAX_NICK or nick_lower != nick_lower.lower():
        raise ValueError("nick inválido para o log")
    if len(ik) != 32:
        raise ValueError("chave de identidade inválida")
    return ENTRY_TAG + bytes([len(name)]) + name + ik + struct.pack(">I", max(created, 0) // DAY)


def entry_v2(index: bytes, ik: bytes, created: int) -> bytes:
    """An entry that names the nick only by its VRF index (see vrf_alpha)."""
    if len(index) != INDEX_LEN or len(ik) != 32:
        raise ValueError("entrada do log inválida")
    return ENTRY_TAG_V2 + index + ik + struct.pack(">I", max(created, 0) // DAY)


def vrf_alpha(nick_lower: str) -> bytes:
    """What the VRF is computed over: the nick, with a domain tag."""
    if not nick_lower or nick_lower != nick_lower.lower():
        raise ValueError("nick inválido para o log")
    return VRF_ALPHA_TAG + nick_lower.encode()


def vrf_index(output: bytes) -> bytes:
    """The index of a nick in kt2 entries: the first 32 bytes of its VRF output."""
    return output[:INDEX_LEN]


def entry_key(name: str | bytes) -> str:
    """One namespace for both formats: the nick itself, or "vrf:" and the index in
    hex (nicks cannot contain ':')."""
    return name if isinstance(name, str) else "vrf:" + name.hex()


def vrf_key_message(vrf_public: bytes) -> bytes:
    if len(vrf_public) != 32:
        raise ValueError("chave do VRF inválida")
    return VRF_KEY_TAG + vrf_public


def sign_vrf_key(log_key, vrf_public: bytes) -> bytes:
    return crypto.sign(log_key, vrf_key_message(vrf_public))


def verify_vrf_key(log_public: bytes, vrf_public: bytes, signature: bytes) -> bool:
    try:
        message = vrf_key_message(vrf_public)
    except ValueError:
        return False
    return crypto.verify(log_public, signature, message)


def parse_entry(data: bytes) -> tuple[str | bytes, bytes, int]:
    """(name, ik, day) of an entry, or ValueError. The name is the nick (kt1)
    or its 32-byte VRF index (kt2)."""
    if data.startswith(ENTRY_TAG_V2):
        if len(data) != len(ENTRY_TAG_V2) + INDEX_LEN + 32 + 4:
            raise ValueError("entrada do log inválida")
        start = len(ENTRY_TAG_V2)
        (day,) = struct.unpack(">I", data[start + INDEX_LEN + 32:])
        return data[start:start + INDEX_LEN], data[start + INDEX_LEN:start + INDEX_LEN + 32], day
    if len(data) < len(ENTRY_TAG) + 1 or not data.startswith(ENTRY_TAG):
        raise ValueError("entrada do log inválida")
    size = data[len(ENTRY_TAG)]
    start = len(ENTRY_TAG) + 1
    if size == 0 or len(data) != start + size + 32 + 4:
        raise ValueError("entrada do log inválida")
    nick = data[start:start + size].decode()
    if nick != nick.lower():
        raise ValueError("entrada do log inválida")
    ik = data[start + size:start + size + 32]
    (day,) = struct.unpack(">I", data[start + size + 32:])
    return nick, ik, day


# --------------------------------------------------------------------- tree

def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _split(n: int) -> int:
    """The largest power of two smaller than n (n > 1)."""
    return 1 << ((n - 1).bit_length() - 1)


class Tree:
    """The Merkle tree over a list of leaf hashes that only ever grows.

    A subtree [start, end) never changes once its leaves exist, so its hash is
    computed once and kept."""

    def __init__(self, leaves: list[bytes] | None = None):
        self.leaves: list[bytes] = list(leaves or [])
        self._cache: dict[tuple[int, int], bytes] = {}

    def __len__(self) -> int:
        return len(self.leaves)

    def append(self, leaf: bytes) -> int:
        self.leaves.append(leaf)
        return len(self.leaves) - 1

    def _mth(self, start: int, end: int) -> bytes:
        n = end - start
        if n == 0:
            return hashlib.sha256(b"").digest()
        if n == 1:
            return self.leaves[start]
        key = (start, end)
        cached = self._cache.get(key)
        if cached is None:
            k = _split(n)
            cached = self._cache[key] = node_hash(self._mth(start, start + k), self._mth(start + k, end))
        return cached

    def root(self, size: int | None = None) -> bytes:
        size = len(self) if size is None else size
        if not 0 <= size <= len(self):
            raise ValueError("tamanho fora do log")
        return self._mth(0, size)

    def inclusion_proof(self, index: int, size: int | None = None) -> list[bytes]:
        """PATH(m, D[n]) of RFC 9162 section 2.1.3.1."""
        size = len(self) if size is None else size
        if not 0 <= index < size <= len(self):
            raise ValueError("índice fora do log")

        def path(m: int, start: int, end: int) -> list[bytes]:
            n = end - start
            if n == 1:
                return []
            k = _split(n)
            if m < k:
                return path(m, start, start + k) + [self._mth(start + k, end)]
            return path(m - k, start + k, end) + [self._mth(start, start + k)]

        return path(index, 0, size)

    def consistency_proof(self, old: int, new: int | None = None) -> list[bytes]:
        """PROOF(m, D[n]) of RFC 9162 section 2.1.4.1; empty when there is
        nothing to prove (an empty or identical old tree)."""
        new = len(self) if new is None else new
        if not 0 <= old <= new <= len(self):
            raise ValueError("tamanhos fora do log")
        if old in (0, new):
            return []

        def subproof(m: int, start: int, end: int, whole: bool) -> list[bytes]:
            n = end - start
            if m == n:
                return [] if whole else [self._mth(start, end)]
            k = _split(n)
            if m <= k:
                return subproof(m, start, start + k, whole) + [self._mth(start + k, end)]
            return subproof(m - k, start + k, end, False) + [self._mth(start, start + k)]

        return subproof(old, 0, new, True)


# ------------------------------------------------------------ compact range

def compact_append(frontier: list[bytes], size: int, leaf: bytes) -> list[bytes]:
    """Add one leaf to the compact form of a tree of ``size`` leaves.

    The compact form keeps one hash per 1-bit of the size: the roots of the
    perfect subtrees the tree is made of, largest first. That is enough to get
    the root after each append, so a monitor can check that the entries it was
    handed are exactly the ones under a signed head without keeping the tree."""
    frontier = list(frontier)
    node, level = leaf, 0
    while size >> level & 1:
        node = node_hash(frontier.pop(), node)
        level += 1
    frontier.append(node)
    return frontier


def compact_root(frontier: list[bytes]) -> bytes:
    """Root of the tree given in compact form (RFC 9162 MTH)."""
    if not frontier:
        return hashlib.sha256(b"").digest()
    root = frontier[-1]
    for node in reversed(frontier[:-1]):
        root = node_hash(node, root)
    return root


# ------------------------------------------------------------- verification

def verify_inclusion(leaf: bytes, index: int, size: int, proof: list[bytes], root: bytes) -> bool:
    """RFC 9162 section 2.1.3.2: is ``leaf`` (a leaf hash) at ``index`` of the
    tree of ``size`` leaves whose root is ``root``?"""
    if not 0 <= index < size or any(len(p) != HASH_LEN for p in proof):
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(old: int, new: int, old_root: bytes, new_root: bytes, proof: list[bytes]) -> bool:
    """RFC 9162 section 2.1.4.2: is the tree of ``new`` leaves an extension of
    the tree of ``old`` leaves (same first ``old`` leaves, nothing rewritten)?"""
    if not 0 <= old <= new or any(len(p) != HASH_LEN for p in proof):
        return False
    if old == new:
        return not proof and old_root == new_root
    if old == 0:
        return not proof      # an empty tree is a prefix of every tree
    if not proof:
        return False
    path = list(proof)
    if old & (old - 1) == 0:          # an exact power of two: the old root is a node of the new tree
        path.insert(0, old_root)
    fn, sn = old - 1, new - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == old_root and sr == new_root and sn == 0


# -------------------------------------------------------------------- heads

def head_message(size: int, root: bytes, timestamp_ms: int) -> bytes:
    """What the log key signs: domain tag, size, root and time (milliseconds)."""
    if len(root) != HASH_LEN or size < 0 or timestamp_ms < 0:
        raise ValueError("cabeça inválida")
    return HEAD_TAG + struct.pack(">Q", size) + root + struct.pack(">Q", timestamp_ms)


def sign_head(key, size: int, root: bytes, timestamp_ms: int) -> bytes:
    return crypto.sign(key, head_message(size, root, timestamp_ms))


def verify_head(log_key: bytes, size: int, root: bytes, timestamp_ms: int, signature: bytes) -> bool:
    try:
        message = head_message(size, root, timestamp_ms)
    except ValueError:
        return False
    return crypto.verify(log_key, signature, message)


# A witness cosigns (log key, size, root) at its own time, after checking that
# the head extends every head it saw before. Its signature never covers the
# log's timestamp: it vouches for the tree, not for the server's clock.

def cosign_message(log_key: bytes, size: int, root: bytes, timestamp_ms: int) -> bytes:
    if len(log_key) != 32 or len(root) != HASH_LEN or size < 0 or timestamp_ms < 0:
        raise ValueError("cossinatura inválida")
    return COSIGN_TAG + log_key + struct.pack(">Q", size) + root + struct.pack(">Q", timestamp_ms)


def cosign(witness_key, log_key: bytes, size: int, root: bytes, timestamp_ms: int) -> bytes:
    return crypto.sign(witness_key, cosign_message(log_key, size, root, timestamp_ms))


def verify_cosign(witness: bytes, log_key: bytes, size: int, root: bytes, timestamp_ms: int,
                  signature: bytes) -> bool:
    try:
        message = cosign_message(log_key, size, root, timestamp_ms)
    except ValueError:
        return False
    return crypto.verify(witness, signature, message)


def key_fingerprint(log_key: bytes) -> str:
    """SHA-256 of the log's public key, in hex: what an operator publishes next
    to the certificate fingerprint."""
    return hashlib.sha256(log_key).hexdigest()


if __name__ == "__main__":       # python -m crptochat.kt audit ...
    import sys

    from .ktaudit import main
    sys.exit(main())
