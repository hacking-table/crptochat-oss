"""ML-KEM-768 in the browser (web/py/crptoweb/pq.py): the adapter over kem.js, here
over OpenSSL behind the same JavaScript-like interface. The real kem.js is tested in
Pyodide (web/smoke.mjs) and against a terminal client (web/e2e.mjs)."""

import asyncio
import hashlib
import importlib
import os
import sys
import types

import pytest

from crptochat import crypto

pytestmark = pytest.mark.skipif(not crypto.HAS_MLKEM, reason="cryptography sem ML-KEM (precisa da 47+)")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "web", "py"))
openssl = crypto._mlkem


class JsError(Exception):
    pass


class Array(bytearray):
    """A Uint8Array as Pyodide shows it."""
    made: list = []

    def __init__(self, data):
        super().__init__(data)
        Array.made.append(self)

    def to_bytes(self):
        return bytes(self)

    def fill(self, value):
        self[:] = bytes([value]) * len(self)


class Kem:
    """kem.js's ml_kem768, over OpenSSL. Its secret key is the seed."""

    def result(self, **arrays):
        return types.SimpleNamespace(**{k: Array(v) for k, v in arrays.items()})

    def keygen(self, seed):
        key = openssl.MLKEM768PrivateKey.from_seed_bytes(bytes(seed))
        return self.result(publicKey=key.public_key().public_bytes_raw(), secretKey=bytes(seed))

    def encapsulate(self, public, message=None):
        try:
            secret, ct = openssl.MLKEM768PublicKey.from_public_bytes(bytes(public)).encapsulate()
        except ValueError as exc:
            raise JsError(str(exc)) from None
        return self.result(sharedSecret=secret, cipherText=ct)

    def decapsulate(self, ct, secret):
        return Array(openssl.MLKEM768PrivateKey.from_seed_bytes(bytes(secret)).decapsulate(bytes(ct)))


@pytest.fixture
def pq(monkeypatch):
    ffi = types.ModuleType("pyodide.ffi")
    ffi.to_js, ffi.JsException = Array, JsError
    monkeypatch.setitem(sys.modules, "pyodide", types.ModuleType("pyodide"))
    monkeypatch.setitem(sys.modules, "pyodide.ffi", ffi)
    monkeypatch.delitem(sys.modules, "crptoweb.pq", raising=False)
    monkeypatch.setattr(crypto, "_mlkem", None)          # as in Pyodide
    monkeypatch.setattr(crypto, "HAS_MLKEM", False)
    Array.made = []
    yield importlib.import_module("crptoweb.pq")
    sys.modules.pop("crptoweb.pq", None)


def test_the_known_answer_is_openssls(pq):
    """FIPS 203, algorithm 17: K is the first half of SHA3-512(m || SHA3-256(ek)).
    Here with OpenSSL's ek for the seed; that kem.js gives the same is in smoke.mjs."""
    ek = openssl.MLKEM768PrivateKey.from_seed_bytes(pq.KAT_SEED).public_key().public_bytes_raw()
    secret = hashlib.sha3_512(pq.KAT_MESSAGE + hashlib.sha3_256(ek).digest()).digest()[:32]
    assert hashlib.sha256(secret).hexdigest() == pq.KAT_ANSWER


def test_a_wrong_or_missing_kem_does_not_start(pq):
    # OpenSSL ignores the message, so its secret is not the known one: a KEM that
    # agrees with itself but not with FIPS 203 looks just like this
    with pytest.raises(RuntimeError, match="autoteste"):
        pq.install(Kem())
    with pytest.raises(AttributeError):
        pq.install(None)
    assert not crypto.HAS_MLKEM


def test_the_chat_does_not_start_without_it(pq, monkeypatch, tmp_path):
    boot = importlib.import_module("crptoweb.boot")
    monkeypatch.setattr(boot, "HOME", str(tmp_path))
    monkeypatch.setattr(asyncio, "to_thread", asyncio.to_thread)      # prepare() replaces it
    monkeypatch.setattr(os, "environ", dict(os.environ))
    with pytest.raises(AttributeError):
        asyncio.run(boot.start(None, "ws://localhost:1", "ana", "senha-longa"))


def test_it_does_what_openssl_does_and_leaves_nothing_behind(pq):
    pq._kem = Kem()
    crypto.use_mlkem(pq)
    assert crypto.HAS_MLKEM
    key = crypto.kem_generate()
    again = crypto.kem_from_seed(crypto.kem_seed(key))            # as the mailbox keeps it
    assert len(crypto.kem_seed(key)) == 64 and crypto.kem_pub(again) == crypto.kem_pub(key)
    native = openssl.MLKEM768PrivateKey.from_seed_bytes(crypto.kem_seed(key))
    secret, ct = crypto.kem_encap(crypto.kem_pub(key))
    assert len(ct) == crypto.KEM_CT and native.decapsulate(ct) == secret == crypto.kem_decap(again, ct)
    assert crypto.kem_seed(crypto.kem_generate()) != crypto.kem_seed(key)
    with pytest.raises(crypto.CryptoError):
        crypto.kem_encap(b"\xff" * crypto.KEM_PUB)                # not a valid key: refused, not used
    with pytest.raises(crypto.CryptoError):
        crypto.kem_decap(key, ct[:-1])
    with pytest.raises(ValueError):
        crypto.kem_from_seed(b"curta")
    assert Array.made and all(not any(a) for a in Array.made)      # wiped
