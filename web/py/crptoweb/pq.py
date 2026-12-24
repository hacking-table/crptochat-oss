"""ML-KEM-768 for the browser. Pyodide's `cryptography` has the mlkem module, but
the OpenSSL under it lacks the algorithm, so the page brings @noble/post-quantum
(kem.js) and this gives it the interface crptochat.crypto expects. Same FIPS 203
algorithm and same 64-byte seeds: the protocol does not change, and keys and
ciphertexts work with every other client."""

from __future__ import annotations

import hashlib
import os

from pyodide.ffi import JsException, to_js

SEED = 64
# SHA-256 of the shared secret FIPS 203 gives for the seed and message below. The
# secret depends on every byte of the public key (tests/test_web_pq.py: from OpenSSL's)
KAT_SEED, KAT_MESSAGE = bytes(range(64)), bytes(range(64, 96))
KAT_ANSWER = "3211693eed5183e918a272986290fdf7419bcae0f2f648533dcfb290ca670c19"

_kem = None                    # the JavaScript object: keygen, encapsulate, decapsulate


def _take(array) -> bytes:
    """Bytes of a Uint8Array, wiped on the JavaScript side."""
    data = array.to_bytes()
    array.fill(0)
    return data


def _call(fn, *args):
    arrays = [to_js(arg) for arg in args]
    try:
        return fn(*arrays)
    except JsException as exc:
        raise ValueError(str(exc)) from None      # what `cryptography` raises for a bad key
    finally:
        for array in arrays:
            array.fill(0)


class MLKEM768PublicKey:
    def __init__(self, raw: bytes):
        self._raw = raw

    @classmethod
    def from_public_bytes(cls, raw: bytes) -> MLKEM768PublicKey:
        return cls(bytes(raw))

    def public_bytes_raw(self) -> bytes:
        return self._raw

    def encapsulate(self, *message: bytes) -> tuple[bytes, bytes]:
        """(shared secret, ciphertext). ``message`` is for the self-test only: without
        it, it comes from the browser's random generator."""
        out = _call(_kem.encapsulate, self._raw, *message)
        return _take(out.sharedSecret), _take(out.cipherText)


class MLKEM768PrivateKey:
    def __init__(self, seed: bytes):
        if len(seed) != SEED:
            raise ValueError("an ML-KEM-768 seed is 64 bytes")
        self._seed = bytes(seed)
        out = _call(_kem.keygen, self._seed)
        self._public, self._secret = _take(out.publicKey), _take(out.secretKey)

    @classmethod
    def generate(cls) -> MLKEM768PrivateKey:
        return cls(os.urandom(SEED))

    @classmethod
    def from_seed_bytes(cls, seed: bytes) -> MLKEM768PrivateKey:
        return cls(seed)

    def private_bytes_raw(self) -> bytes:
        return self._seed

    def public_key(self) -> MLKEM768PublicKey:
        return MLKEM768PublicKey(self._public)

    def decapsulate(self, ciphertext: bytes) -> bytes:
        return _take(_call(_kem.decapsulate, ciphertext, self._secret))


def install(kem) -> None:
    """Turns the post-quantum layer on with ``kem`` (kem.js's ml_kem768), after a
    known-answer test. Raises if it does not work: the chat must not go on without
    the layer in silence."""
    global _kem
    import sys

    from crptochat import crypto
    if crypto.HAS_MLKEM:       # a future Pyodide whose OpenSSL has it
        return
    _kem = kem
    key = MLKEM768PrivateKey.from_seed_bytes(KAT_SEED)
    secret, ciphertext = key.public_key().encapsulate(KAT_MESSAGE)
    if hashlib.sha256(secret).hexdigest() != KAT_ANSWER or key.decapsulate(ciphertext) != secret:
        raise RuntimeError("a camada pós-quântica não passou no autoteste")
    crypto.use_mlkem(sys.modules[__name__])
