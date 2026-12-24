"""Cryptographic building blocks.

Primitives (all from the `cryptography` library, no home-made ciphers):
  * Ed25519            long-term identity of a nickname (signatures)
  * X25519             per-session key agreement (thrown away on disconnect)
  * ChaCha20-Poly1305  authenticated encryption
  * HKDF-SHA256        key derivation
  * HMAC-SHA256        symmetric hash ratchet for channel messages
  * scrypt             passphrase stretching (identity file, private channels)
  * ML-KEM-768         post-quantum key encapsulation, mixed with X25519 (when available)
"""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import os
import struct

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

def _load_mlkem():
    """ML-KEM (FIPS 203) arrived in cryptography 47; without it, no post-quantum layer.
    Importing is not enough: the module exists even where the OpenSSL underneath
    has no ML-KEM (e.g. the build in Pyodide), and then only using it fails."""
    try:
        from cryptography.exceptions import InternalError, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError:      # pragma: no cover
        return None
    try:
        mlkem.MLKEM768PrivateKey.generate()
    except (UnsupportedAlgorithm, InternalError):  # pragma: no cover - backend/provider dependent
        # Some OpenSSL providers expose the module but cannot instantiate
        # ML-KEM (for example when their entropy source is unavailable).  This
        # optional layer must then be disabled rather than making every client
        # and administrative command fail at import time.
        return None
    return mlkem


_mlkem = _load_mlkem()
HAS_MLKEM = _mlkem is not None


def use_mlkem(provider) -> None:
    """Another ML-KEM-768 with the interface of `cryptography`'s mlkem module, where
    that one does not work (the browser: web/py/crptoweb/pq.py)."""
    global _mlkem, HAS_MLKEM
    _mlkem, HAS_MLKEM = provider, True


SCRYPT_N = 2 ** 15
PAD_BLOCK = 64
ZERO_NONCE = b"\x00" * 12
MAX_CHAIN_SKIP = 2000
# Envelope counters are encoded as unsigned 32-bit integers.  A message key
# must never be paired with a wrapped counter (which would also repeat the
# fixed AEAD nonce used with that one-time key), so exhaustion is terminal for
# that chain.  In practice this is far beyond a normal session, but keeping
# the bound here turns a future overflow into a controlled CryptoError instead
# of an implementation-dependent struct/OverflowError.
MAX_MESSAGE_INDEX = 2 ** 32 - 1


class CryptoError(Exception):
    """Decryption / verification failure."""


# --------------------------------------------------------------- key helpers

def ed_generate() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def ed_from_seed(seed: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed)


def ed_seed(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def ed_pub(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def x_generate() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def x_pub(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


KEM_PUB = 1184          # ML-KEM-768 encapsulation key
KEM_CT = 1088           # ML-KEM-768 ciphertext


def kem_generate():
    return _mlkem.MLKEM768PrivateKey.generate()


def kem_pub(key) -> bytes:
    return key.public_key().public_bytes_raw()


def kem_seed(key) -> bytes:
    return key.private_bytes_raw()


def kem_from_seed(seed: bytes):
    return _mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)


def kem_encap(pub: bytes) -> tuple[bytes, bytes]:
    """(shared secret, ciphertext) for the holder of ``pub``."""
    try:
        return _mlkem.MLKEM768PublicKey.from_public_bytes(pub).encapsulate()
    except (ValueError, TypeError) as exc:
        raise CryptoError("bad ML-KEM key") from exc


def kem_decap(key, ct: bytes) -> bytes:
    if key is None or len(ct) != KEM_CT:
        raise CryptoError("no ML-KEM key for this ciphertext")
    try:
        return key.decapsulate(ct)
    except (ValueError, TypeError) as exc:
        raise CryptoError("bad ML-KEM ciphertext") from exc


def sign(key: Ed25519PrivateKey, message: bytes) -> bytes:
    return key.sign(message)


def verify(pub: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


FP_ITERATIONS = 5200


@functools.lru_cache(maxsize=1024)
def _fp_digits(ik: bytes) -> tuple[str, ...]:
    # Iterated hash (as in Signal's safety numbers): makes searching for a
    # key whose fingerprint merely looks similar much more expensive.
    digest = b"crptochat-fp-v2" + ik
    for _ in range(FP_ITERATIONS):
        digest = hashlib.sha512(digest + ik).digest()
    return tuple(f"{int.from_bytes(digest[i * 5:i * 5 + 5], 'big') % 100000:05d}" for i in range(6))


def fingerprint(ik: bytes) -> str:
    """Fingerprint of an identity key: 6 groups of 5 digits (~100 bits)."""
    return " ".join(_fp_digits(ik))


def safety_number(ik_a: bytes, ik_b: bytes) -> str:
    """Number shared by two people: both see the same 12 groups, whoever asks.
    If the server swapped either key, the two sides see different numbers."""
    lo, hi = sorted((ik_a, ik_b))
    return " ".join(_fp_digits(lo) + _fp_digits(hi))


def legacy_fingerprint(ik: bytes) -> str:
    """Hex fingerprint shown by older clients, for comparing with them."""
    digest = hashlib.sha256(b"crptochat-fp-v1" + ik).hexdigest().upper()[:20]
    return " ".join(digest[i:i + 4] for i in range(0, 20, 4))


def guest_nick(ik: bytes) -> str:
    """Nickname of an anonymous session: derived from its throwaway key, so
    nobody can pick someone else's and everyone can check it."""
    return "anon-" + hashlib.sha256(b"crptochat-guest-v1" + ik).hexdigest()[:8]


# ------------------------------------------------------------------- KDFs

def hkdf(key: bytes, info: bytes, length: int = 32, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(key)


def scrypt_key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(passphrase.encode("utf-8"))


def channel_secrets(passphrase: str, salt: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive (auth, psk, history key) for a private channel from its password.

    One scrypt (N=2^15, r=8, p=1) with the channel's own random salt, then
    HKDF with a different label for each key:
    ``auth`` is shown to the server as an access token (it stores only a hash);
    ``psk`` never leaves the clients and wraps the sender keys, so that even a
    server that injects a fake member cannot read a private channel;
    ``hkey`` encrypts the optional stored history (see history_seal).
    """
    master = scrypt_key(passphrase, salt)
    return (hkdf(master, b"crptochat-chan-auth-v1"), hkdf(master, b"crptochat-chan-psk-v1"),
            hkdf(master, b"crptochat-chan-history-v1"))


def random_passphrase() -> str:
    """A channel password nobody has to invent: 128 random bits in base32,
    in groups of 4 (e.g. ``k3qa-7mzt-...``). Too long to brute-force from the
    verifier the server keeps, unlike a password a person would pick."""
    raw = base64.b32encode(os.urandom(20)).decode().lower().rstrip("=")[:26]   # 26 * 5 = 130 bits
    return "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))


def channel_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    """(auth, psk) for a private channel (see channel_secrets)."""
    return channel_secrets(passphrase, salt)[:2]


# ------------------------------------------------- private-channel history
#
# A copy of each message, encrypted with the channel's history key (derived
# from the password) and signed by the sender's identity, so that whoever
# knows the password can read the last messages even after joining later.
# The epoch changes when the password changes, so old copies no longer open.

def _history_aad(chan: str, epoch: int) -> bytes:
    return b"crptochat-hist-v1|" + chan.encode() + b"|" + str(epoch).encode()


def history_signed(chan: str, epoch: int, nick: str, ts: int, text: str, line_id: str) -> bytes:
    """What the author signs: channel, epoch, author, time, a random id unique
    to this line (so a copy replayed by someone else is recognised) and the text."""
    return b"crptochat-hist-sig-v2|" + _history_aad(chan, epoch) + b"|" + nick.lower().encode() + b"|" \
        + str(ts).encode() + b"|" + line_id.encode() + b"|" + text.encode()


def history_seal(hkey: bytes, chan: str, epoch: int, plaintext: bytes) -> bytes:
    return seal(hkey, pad(plaintext), _history_aad(chan, epoch))


def history_open(hkey: bytes, chan: str, epoch: int, blob: bytes) -> bytes:
    return unpad(unseal(hkey, blob, _history_aad(chan, epoch)))


def auth_verifier(auth: bytes) -> bytes:
    """What the server stores for a private channel."""
    return hashlib.sha256(b"crptochat-verifier-v1" + auth).digest()


# ----------------------------------------------------------- signed messages

def auth_message(nonce: bytes, nick: str, dh: bytes) -> bytes:
    return b"crptochat-auth-v1|" + nonce + b"|" + nick.encode() + b"|" + dh


def dh_message(nick: str, dh: bytes) -> bytes:
    return b"crptochat-dh-v1|" + nick.lower().encode() + b"|" + dh


# ------------------------------------------------------------------- AEAD

PAD_BUCKET_MAX = 4096


def padded_size(length: int) -> int:
    """Size after padding ``length`` bytes (the 0x80 marker included).

    Up to 4 KiB, the next power of two (64, 128, 256 ... 4096): a short "ok"
    and a whole paragraph look the same on the wire, which matters because
    short messages are most of a conversation. Above that (voice, files,
    long pastes), multiples of 64 bytes, so bulky traffic does not double."""
    length += 1
    if length <= PAD_BUCKET_MAX:
        size = PAD_BLOCK
        while size < length:
            size *= 2
        return size
    return length + (-length % PAD_BLOCK)


def pad(data: bytes) -> bytes:
    """ISO/IEC 7816-4 padding to hide the exact message length (see padded_size).
    Any padding length opens with unpad, so older clients read it as before."""
    size = padded_size(len(data))
    return data + b"\x80" + b"\x00" * (size - len(data) - 1)


def unpad(data: bytes) -> bytes:
    idx = data.rfind(b"\x80")
    if idx < 0 or any(data[idx + 1:]):
        raise CryptoError("bad padding")
    return data[:idx]


def seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def unseal(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 28:
        raise CryptoError("short ciphertext")
    try:
        return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], aad)
    except InvalidTag as exc:
        raise CryptoError("decryption failed") from exc


def pair_key(my_dh: X25519PrivateKey, their_dh: bytes, ik_a: bytes, ik_b: bytes) -> bytes:
    """Session key between two users, bound to both identity keys."""
    try:
        shared = my_dh.exchange(X25519PublicKey.from_public_bytes(their_dh))
    except ValueError as exc:
        raise CryptoError("bad dh key") from exc
    lo, hi = sorted((ik_a, ik_b))
    return hkdf(shared, b"crptochat-pair-v1|" + lo + hi)


# ------------------------------------------------- channel sender-key ratchet

class Chain:
    """Symmetric hash ratchet. Each message uses a fresh key; old keys are
    unrecoverable, so someone who joins later cannot decrypt earlier traffic."""

    __slots__ = ("ck", "n")

    def __init__(self, ck: bytes | None = None, n: int = 0):
        self.ck = ck if ck is not None else os.urandom(32)
        self.n = n

    def step(self) -> tuple[int, bytes]:
        if self.n > MAX_MESSAGE_INDEX:
            raise CryptoError("message counter exhausted")
        mk = hmac.new(self.ck, b"\x01", hashlib.sha256).digest()
        n = self.n
        self.ck = hmac.new(self.ck, b"\x02", hashlib.sha256).digest()
        self.n += 1
        return n, mk

    def copy(self) -> "Chain":
        return Chain(self.ck, self.n)


def _msg_aad(chan: str, sender: str, n: int) -> bytes:
    return b"crptochat-msg-v1|" + chan.encode() + b"|" + sender.lower().encode() + b"|" + struct.pack(">I", n)


def channel_encrypt(chain: Chain, signer: Ed25519PrivateKey, chan: str, sender: str, plaintext: bytes) -> bytes:
    n, mk = chain.step()
    aad = _msg_aad(chan, sender, n)
    ct = ChaCha20Poly1305(mk).encrypt(ZERO_NONCE, pad(plaintext), aad)
    return struct.pack(">I", n) + sign(signer, aad + ct) + ct


def channel_decrypt(chain: Chain, sender_ik: bytes, chan: str, sender: str, body: bytes) -> bytes:
    """Decrypt and advance ``chain``. The chain is untouched on failure."""
    if len(body) < 4 + 64 + 16:
        raise CryptoError("short message")
    n = struct.unpack(">I", body[:4])[0]
    sig, ct = body[4:68], body[68:]
    aad = _msg_aad(chan, sender, n)
    if not verify(sender_ik, sig, aad + ct):
        raise CryptoError("bad signature")
    if n < chain.n:
        raise CryptoError("replayed or old message")
    if n - chain.n > MAX_CHAIN_SKIP:
        raise CryptoError("chain gap too large")
    work = chain.copy()
    while work.n < n:
        work.step()
    _, mk = work.step()
    try:
        plaintext = unpad(ChaCha20Poly1305(mk).decrypt(ZERO_NONCE, ct, aad))
    except InvalidTag as exc:
        raise CryptoError("decryption failed") from exc
    chain.ck, chain.n = work.ck, work.n
    return plaintext


# ------------------------------------------ direct-message ratchet (v2)
#
# Root: the pairwise key of the current sessions (each side's X25519 session
# key is fresh per login and signed by its identity key). From it, one hash
# ratchet per direction: every envelope uses a new message key and the chain
# moves on, so keys of envelopes already handled are gone. Body layout:
#     0x02 | n (4 bytes) | ChaCha20-Poly1305(mk_n, zero nonce, pad(plaintext))

DM_V2 = 0x02


def dm_chains(root: bytes, my_ik: bytes, peer_ik: bytes) -> tuple[Chain, Chain]:
    """(sending, receiving) chains for this pair of sessions."""
    send = hkdf(root, b"crptochat-dm-chain-v2|" + my_ik + peer_ik)
    recv = hkdf(root, b"crptochat-dm-chain-v2|" + peer_ik + my_ik)
    return Chain(send), Chain(recv)


def _dm_aad(sender: str, recipient: str, n: int) -> bytes:
    return (b"crptochat-dm-v2|" + sender.lower().encode() + b"|" + recipient.lower().encode()
            + b"|" + struct.pack(">I", n))


def dm_encrypt(chain: Chain, sender: str, recipient: str, plaintext: bytes) -> bytes:
    n, mk = chain.step()
    ct = ChaCha20Poly1305(mk).encrypt(ZERO_NONCE, pad(plaintext), _dm_aad(sender, recipient, n))
    return bytes([DM_V2]) + struct.pack(">I", n) + ct


def dm_decrypt(chain: Chain, sender: str, recipient: str, body: bytes) -> bytes:
    """Decrypt and advance ``chain``; on any failure the chain is untouched."""
    if len(body) < 5 + 16 or body[0] != DM_V2:
        raise CryptoError("not a v2 direct envelope")
    n = struct.unpack(">I", body[1:5])[0]
    if n < chain.n:
        raise CryptoError("replayed or old direct message")
    if n - chain.n > MAX_CHAIN_SKIP:
        raise CryptoError("chain gap too large")
    work = chain.copy()
    while work.n < n:          # envelopes lost in between (e.g. refused by the relay)
        work.step()
    _, mk = work.step()
    try:
        plaintext = unpad(ChaCha20Poly1305(mk).decrypt(ZERO_NONCE, body[5:], _dm_aad(sender, recipient, n)))
    except InvalidTag as exc:
        raise CryptoError("decryption failed") from exc
    chain.ck, chain.n = work.ck, work.n
    return plaintext


# ---------------------------------------------------------- file stream AEAD

FILE_CHUNK = 64 * 1024


def file_encrypt_chunk(key: bytes, index: int, chunk: bytes, last: bool) -> bytes:
    nonce = struct.pack(">4xQ", index)
    return ChaCha20Poly1305(key).encrypt(nonce, chunk, b"\x01" if last else b"\x00")


def file_decrypt_chunk(key: bytes, index: int, blob: bytes, last: bool) -> bytes:
    nonce = struct.pack(">4xQ", index)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, blob, b"\x01" if last else b"\x00")
    except InvalidTag as exc:
        raise CryptoError("file chunk authentication failed") from exc


# ------------------------------------------- direct messages: Double Ratchet (v3)
#
# On top of the per-direction hash ratchet (v2), every change of turn brings a
# fresh X25519 key: whoever starts answering generates a new key pair and the
# root key absorbs DH(new key, the other's latest key). Someone who copies a
# client's state therefore loses access as soon as the other side answers with
# a key they do not know (post-compromise security), besides the forward
# secrecy the chains already give. Envelope layout:
#     0x03 | dh (32) | pn (4) | n (4) | ChaCha20-Poly1305(mk, zero nonce, pad(plaintext))
# dh is the sender's current ratchet key, pn how many messages the sender
# sent on its previous chain, n the index on the current one. The header is
# authenticated (AAD) but not encrypted.
#
# Post-quantum layer (ML-KEM-768, when both clients have it): each session also
# has an ML-KEM key pair, whose public part travels inside the encrypted
# envelopes ("kp"). The first time a side makes a DH step knowing the other's
# ML-KEM key, it also encapsulates to it and mixes the shared secret into the
# root together with the DH output: (RK, CK) = HKDF(salt=RK, DH || ss_mlkem).
# Every envelope of that chain carries the ciphertext:
#     0x05 | dh (32) | pn (4) | n (4) | ML-KEM ciphertext (1088) | AEAD
# so the side that receives it, whichever envelope arrives first, makes the
# same mix. From then on the root (and everything derived from it) holds a
# secret that a quantum computer would not recover from the recorded traffic.

DM_V3 = 0x03
DM_V3_PQ = 0x05           # same, with an ML-KEM ciphertext after the header (see below)
DR_HEADER = 32 + 4 + 4
MAX_SKIPPED = 2000            # message keys kept for envelopes that arrive out of order


def _dr_aad(prefix: bytes, kind: int, header: bytes) -> bytes:
    # v3 as in 1.12 (no type byte); the post-quantum variant also binds its type
    return prefix + header if kind == DM_V3 else prefix + bytes([kind]) + header


def _kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    out = HKDF(algorithm=hashes.SHA256(), length=64, salt=rk, info=b"crptochat-dr-rk-v1").derive(dh_out)
    return out[:32], out[32:]


def _dh(priv: X25519PrivateKey, pub: bytes) -> bytes:
    try:
        return priv.exchange(X25519PublicKey.from_public_bytes(pub))
    except ValueError as exc:
        raise CryptoError("bad ratchet key") from exc


class DoubleRatchet:
    """State of one pair of sessions. Both sides start from the pairwise key of
    the sessions (``root``) and their signed session keys; the side with the
    lower identity key plays Alice (makes the first DH step right away), the
    other one may still send first, on an initial chain both can derive."""

    def __init__(self, root: bytes, my_ik: bytes, peer_ik: bytes, my_dh: X25519PrivateKey, peer_dh: bytes,
                 my_kem=None, peer_kem: bytes | None = None):
        lo, hi = sorted((my_ik, peer_ik))
        self.my_kem, self.peer_kem = my_kem, peer_kem
        self.send_ct: bytes | None = None       # ML-KEM ciphertext of the current sending chain
        self.pq_sent = self.pq_received = False
        rk = hkdf(root, b"crptochat-dr-root-v1|" + lo + hi)
        first = hkdf(root, b"crptochat-dr-first-v1|" + lo + hi)     # chain of Bob's first messages
        self.skipped: dict[tuple[bytes, int], bytes] = {}
        self.ns = self.nr = self.pn = 0
        if my_ik == lo:     # Alice
            self.dhs = X25519PrivateKey.generate()
            self.dhr: bytes | None = peer_dh
            self.ckr: bytes | None = first
            self.rk = rk
            self.cks = self._sending_step(peer_dh)
        else:               # Bob
            self.dhs, self.dhr, self.ckr = my_dh, None, None
            self.rk, self.cks = rk, first

    # a state is replaced only when an envelope opened: copy, work, commit
    def _copy(self) -> "DoubleRatchet":
        new = object.__new__(DoubleRatchet)
        new.__dict__.update(self.__dict__)
        new.skipped = dict(self.skipped)
        return new

    @property
    def pq(self) -> bool:
        """The root already holds an ML-KEM secret (in either direction)."""
        return self.pq_sent or self.pq_received

    def _sending_step(self, their_dh: bytes) -> bytes:
        """DH step for a new sending chain (self.dhs is the new key); mixes an
        ML-KEM secret the first time the other's ML-KEM key is known."""
        secret = _dh(self.dhs, their_dh)
        self.send_ct = None
        if self.peer_kem is not None and not self.pq_sent and HAS_MLKEM:
            ss, self.send_ct = kem_encap(self.peer_kem)
            secret += ss
            self.pq_sent = True
        self.rk, cks = _kdf_rk(self.rk, secret)
        return cks

    @staticmethod
    def _step(ck: bytes) -> tuple[bytes, bytes]:
        return hmac.new(ck, b"\x02", hashlib.sha256).digest(), hmac.new(ck, b"\x01", hashlib.sha256).digest()

    def encrypt(self, plaintext: bytes, aad_prefix: bytes) -> bytes:
        if self.ns > MAX_MESSAGE_INDEX or self.pn > MAX_MESSAGE_INDEX:
            raise CryptoError("message counter exhausted")
        header = x_pub(self.dhs) + struct.pack(">II", self.pn, self.ns)
        kind = DM_V3
        if self.send_ct is not None:
            header, kind = header + self.send_ct, DM_V3_PQ
        self.cks, mk = self._step(self.cks)
        self.ns += 1
        ct = ChaCha20Poly1305(mk).encrypt(ZERO_NONCE, pad(plaintext), _dr_aad(aad_prefix, kind, header))
        return bytes([kind]) + header + ct

    def _skip(self, until: int) -> None:
        if self.ckr is None:
            return
        if until - self.nr > MAX_CHAIN_SKIP:
            raise CryptoError("chain gap too large")
        while self.nr < until:
            self.ckr, mk = self._step(self.ckr)
            self.skipped[(self.dhr, self.nr)] = mk
            self.nr += 1
            while len(self.skipped) > MAX_SKIPPED:
                del self.skipped[next(iter(self.skipped))]

    def decrypt(self, body: bytes, aad_prefix: bytes) -> bytes:
        """Open an envelope; the state changes only if it opens."""
        size = {DM_V3: DR_HEADER, DM_V3_PQ: DR_HEADER + KEM_CT}.get(body[0] if body else -1)
        if size is None or len(body) < 1 + size + 16:
            raise CryptoError("not a v3 direct envelope")
        header, ct = body[1:1 + size], body[1 + size:]
        dh, (pn, n) = header[:32], struct.unpack(">II", header[32:40])
        kem_ct = header[40:] or None
        aad = _dr_aad(aad_prefix, body[0], header)

        def open_with(mk: bytes) -> bytes:
            try:
                return unpad(ChaCha20Poly1305(mk).decrypt(ZERO_NONCE, ct, aad))
            except InvalidTag as exc:
                raise CryptoError("decryption failed") from exc

        mk = self.skipped.get((dh, n))
        if mk is not None:                       # arrived late, after later ones
            plaintext = open_with(mk)
            del self.skipped[(dh, n)]
            return plaintext
        work = self._copy()
        if dh != work.dhr:                       # they changed turn: DH ratchet step
            work._skip(pn)
            work.pn, work.ns, work.nr = work.ns, 0, 0
            work.dhr = dh
            secret = _dh(work.dhs, dh)
            if kem_ct is not None:               # they mixed an ML-KEM secret into this step
                secret += kem_decap(work.my_kem, kem_ct)
                work.pq_received = True
            work.rk, work.ckr = _kdf_rk(work.rk, secret)
            work.dhs = X25519PrivateKey.generate()
            work.cks = work._sending_step(dh)
        if n < work.nr:
            raise CryptoError("replayed or old direct message")
        work._skip(n)
        work.ckr, mk = work._step(work.ckr)
        work.nr += 1
        plaintext = open_with(mk)
        self.__dict__.update(work.__dict__)
        return plaintext


def dm_v3_aad(sender: str, recipient: str) -> bytes:
    return b"crptochat-dm-v3|" + sender.lower().encode() + b"|" + recipient.lower().encode() + b"|"


# --------------------------------------------- offline messages (mailbox, v1)
#
# X3DH-style start for someone who is offline. The recipient publishes a signed
# X25519 prekey (SPK, rotated) and one-time X25519 prekeys (OPK, each handed out
# once by the server). The sender makes an ephemeral key EK and derives
#     SK = HKDF(DH(EK, SPK) || DH(EK, OPK), "crptochat-mail-v1" | ik_B | EK | ids)
# then a hash chain from SK, one key per envelope. Envelope (opaque to the
# server, which stores only the recipient and the time):
#     0x04 | EK (32) | spk_id (4) | opk_id (4, 0xFFFFFFFF: none) | n (4) | AEAD
# Who wrote it travels inside the AEAD, with an Ed25519 signature over the
# header, recipient, sender, time and content: the server never learns the
# sender from the stored envelope, and cannot forge one.

MAIL_V1 = 0x04
MAIL_PQ = 0x05            # same, plus an ML-KEM-768 ciphertext to the recipient's signed KEM prekey
NO_OPK = 0xFFFFFFFF
MAIL_PREFIX = 1 + 32 + 4 + 4
MAIL_HEADER = MAIL_PREFIX + 4
MAX_MAIL_INDEX = 10_000


def spk_message(nick: str, spk_id: int, spk: bytes) -> bytes:
    return b"crptochat-spk-v1|" + nick.lower().encode() + b"|" + str(spk_id).encode() + b"|" + spk


def kem_prekey_message(nick: str, spk_id: int, kem: bytes) -> bytes:
    return b"crptochat-kem-prekey-v1|" + nick.lower().encode() + b"|" + str(spk_id).encode() + b"|" + kem


def mail_header_len(body: bytes) -> int:
    if body[:1] == bytes([MAIL_PQ]):
        return MAIL_HEADER + KEM_CT
    return MAIL_HEADER


def _mail_info(recipient_ik: bytes, ek: bytes, spk_id: int, opk_id: int) -> bytes:
    return b"crptochat-mail-v1|" + recipient_ik + ek + struct.pack(">II", spk_id, opk_id)


def mail_start(recipient_ik: bytes, spk_id: int, spk: bytes, opk_id: int | None, opk: bytes | None,
               kem: bytes | None = None) -> tuple[bytes, bytes]:
    """Sender side: (header prefix, SK). The ephemeral private key is not kept.
    With the recipient's ML-KEM prekey, its shared secret joins the DH ones
    (as in Signal's PQXDH) and the ciphertext goes in the header."""
    ek = X25519PrivateKey.generate()
    ek_pub = x_pub(ek)
    secret = _dh(ek, spk) + (_dh(ek, opk) if opk is not None else b"")
    oid = NO_OPK if opk_id is None else opk_id
    ids = struct.pack(">II", spk_id, oid)
    if kem is not None and HAS_MLKEM:
        ss, ct = kem_encap(kem)
        sk = hkdf(secret + ss, _mail_info(recipient_ik, ek_pub, spk_id, oid) + b"|mlkem768|" + ct)
        return bytes([MAIL_PQ]) + ek_pub + ids + ct, sk
    sk = hkdf(secret, _mail_info(recipient_ik, ek_pub, spk_id, oid))
    return bytes([MAIL_V1]) + ek_pub + ids, sk


def mail_parse(body: bytes) -> tuple[bytes, int, int | None, int]:
    """(EK, spk_id, opk_id or None, n) of an envelope; raises CryptoError."""
    if not body or body[0] not in (MAIL_V1, MAIL_PQ) or len(body) < mail_header_len(body) + 16:
        raise CryptoError("not a mailbox envelope")
    spk_id, opk_id = struct.unpack(">II", body[33:MAIL_PREFIX])
    n = struct.unpack(">I", body[mail_header_len(body) - 4:mail_header_len(body)])[0]
    if n > MAX_MAIL_INDEX:
        raise CryptoError("mailbox index too large")
    return body[1:33], spk_id, None if opk_id == NO_OPK else opk_id, n


def mail_kem_ct(body: bytes) -> bytes | None:
    return body[MAIL_PREFIX:MAIL_PREFIX + KEM_CT] if body[:1] == bytes([MAIL_PQ]) else None


def mail_secret(recipient_ik: bytes, ek: bytes, spk_id: int, spk_priv: X25519PrivateKey,
                opk_id: int | None, opk_priv: X25519PrivateKey | None,
                kem_priv=None, kem_ct: bytes | None = None) -> bytes:
    """Recipient side: the same SK."""
    secret = _dh(spk_priv, ek) + (_dh(opk_priv, ek) if opk_priv is not None else b"")
    info = _mail_info(recipient_ik, ek, spk_id, NO_OPK if opk_id is None else opk_id)
    if kem_ct is not None:
        return hkdf(secret + kem_decap(kem_priv, kem_ct), info + b"|mlkem768|" + kem_ct)
    return hkdf(secret, info)


def _mail_aad(recipient: str, header: bytes) -> bytes:
    return b"crptochat-mail-v1|" + recipient.lower().encode() + b"|" + header


def mail_signed(header: bytes, recipient: str, sender: str, ts: int, payload: str) -> bytes:
    return (b"crptochat-mail-sig-v1|" + header + b"|" + recipient.lower().encode() + b"|"
            + sender.lower().encode() + b"|" + str(ts).encode() + b"|" + payload.encode())


def mail_encrypt(chain: Chain, prefix: bytes, recipient: str, plaintext: bytes) -> bytes:
    n, mk = chain.step()
    header = prefix + struct.pack(">I", n)
    return header + ChaCha20Poly1305(mk).encrypt(ZERO_NONCE, pad(plaintext), _mail_aad(recipient, header))


def mail_decrypt(sk: bytes, recipient: str, body: bytes) -> bytes:
    _, _, _, n = mail_parse(body)
    chain = Chain(sk)
    while chain.n < n:
        chain.step()
    _, mk = chain.step()
    size = mail_header_len(body)
    header = body[:size]
    try:
        return unpad(ChaCha20Poly1305(mk).decrypt(ZERO_NONCE, body[size:], _mail_aad(recipient, header)))
    except InvalidTag as exc:
        raise CryptoError("decryption failed") from exc


def x_private_bytes(key: X25519PrivateKey) -> bytes:
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def x_from_private(raw: bytes) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(raw)
