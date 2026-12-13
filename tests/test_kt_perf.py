"""Joining a channel with key transparency on: every contact's VRF proof is
checked (crptochat/vrf.py) and key_log.json is kept up to date
(crptochat/ktmonitor.py). Both have to stay cheap, or a busy channel stalls the
client: the arithmetic must match the plain definition, a proof is checked once,
and the file is written when something changed, not once per contact."""

import asyncio
import json
import os
import random

import pytest
from test_e2e import Harness, run, until

from crptochat import crypto, kt, ktmonitor, vrf
from crptochat.store import Store


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CRPTOCHAT_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(crypto, "SCRYPT_N", 2 ** 10)
    return tmp_path


# ------------------------------------------------------------- the arithmetic

def naive_mul(scalar, point):
    """scalar * point straight from the definition: double and add, nothing else."""
    result = vrf.IDENTITY
    while scalar:
        if scalar & 1:
            result = vrf._add(result, point)
        point = vrf._add(point, point)
        scalar >>= 1
    return result


def naive_decode(data):
    """RFC 8032, 5.1.3 with a separate inversion and square root."""
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= vrf.P:
        return None
    x2 = (y * y - 1) * pow(vrf.D * y * y + 1, vrf.P - 2, vrf.P) % vrf.P
    if x2 == 0:
        return None if sign else (0, y, 1, 0)
    x = pow(x2, (vrf.P + 3) // 8, vrf.P)
    if (x * x - x2) % vrf.P:
        x = x * vrf.SQRT_M1 % vrf.P
    if (x * x - x2) % vrf.P:
        return None
    if x & 1 != sign:
        x = vrf.P - x
    return (x, y, 1, x * y % vrf.P)


def test_the_fast_arithmetic_matches_the_definition():
    rng = random.Random(9381)
    order2 = (0, vrf.P - 1, 1, 0)                         # (0, -1): a point of order 2
    points = [vrf.B, naive_mul(rng.getrandbits(200), vrf.B), vrf._add(vrf.B, order2), order2, vrf.IDENTITY]
    scalars = [0, 1, 2, 7, 8, 15, 16, 17, vrf.Q - 1, vrf.Q, vrf.Q + 1, 2 ** 255 - 1, 2 ** 256 - 1]
    scalars += [rng.getrandbits(256) for _ in range(12)]
    for point in points:
        assert vrf._equal(vrf._double(point), vrf._add(point, point))
        assert vrf._equal(vrf._mul8(point), naive_mul(8, point))
        assert vrf._equal(vrf._add(point, vrf._neg(point)), vrf.IDENTITY)
        rows, tables = vrf._fixed_table(point), vrf._odd_multiples(point, 5)
        for k in scalars:
            want = naive_mul(k, point)
            assert vrf._equal(vrf._mul(k, point), want), k                  # secret scalars (prove)
            assert vrf._equal(vrf._mul_fixed(k, rows), want), k             # fixed points (verify)
            assert vrf._equal(vrf._mul_public((k, tables)), want), k        # wNAF (verify)
        k1, k2 = rng.getrandbits(253), rng.getrandbits(253)
        assert vrf._equal(vrf._mul_public((k1, tables), (k2, vrf._odd_multiples(vrf.B, 5))),
                          vrf._add(naive_mul(k1, point), naive_mul(k2, vrf.B)))
    encoded = vrf._encode_all(points)
    assert encoded == [vrf.encode_point(p) for p in points]

    # decoding: one exponentiation instead of an inversion and a square root
    samples = [rng.randbytes(32) for _ in range(400)]
    for y in (0, 1, 2, vrf.P - 1, vrf.P, vrf.P + 1, 2 ** 255 - 1):
        for sign in (0, 1):
            samples.append((y | sign << 255).to_bytes(32, "little"))
    for data in samples:
        assert vrf.decode_point(data) == naive_decode(data), data.hex()


def test_verifying_a_proof_takes_few_point_operations(monkeypatch):
    """The plain double-and-add took about 3600 point additions per proof
    (~17 ms each in Python): a channel of 30 people meant half a second of
    stalled client per join, and seconds when several joined at once."""
    seed = os.urandom(32)
    pk, proof = vrf.public_key(seed), vrf.prove(seed, b"alice")
    assert vrf.verify(pk, b"alice", proof) is not None       # the key's tables, built once per key
    count = {"ops": 0}

    def counted(fn):
        def wrapper(*args):
            count["ops"] += 1
            return fn(*args)
        return wrapper

    for name in ("_add", "_double"):
        if hasattr(vrf, name):
            monkeypatch.setattr(vrf, name, counted(getattr(vrf, name)))
    assert vrf.verify(pk, b"alice", proof) == vrf.proof_to_hash(proof)
    assert count["ops"] < 800, count


# --------------------------------------------------------------- the client

def test_a_vrf_proof_is_checked_once(home, monkeypatch):
    async def main():
        async with Harness(home) as h:
            await h.client("bob")
            alice = await h.client("alice")
            await alice.kt.sync()
            proof = h.server._kt_proof("bob")["vrf"]
            calls = []
            real = vrf.verify

            def counting(*args):
                calls.append(args[1])
                return real(*args)

            monkeypatch.setattr(vrf, "verify", counting)
            for _ in range(5):                       # whois, rechecks...: one check
                assert alice.kt.learn_name("bob", proof)
                assert alice.kt.learn_name("BOB", proof)
            assert calls == [kt.vrf_alpha("bob")]
            # the remembered answer is for that nick only
            assert not alice.kt.learn_name("carol", proof)
            assert not alice.kt.learn_name("carol", proof)
            assert "carol" not in alice.kt.names
    run(main())


def test_key_log_writes_are_grouped_and_evidence_is_not_delayed(home, monkeypatch):
    async def main():
        async with Harness(home) as h:
            others = [await h.client(f"user{i}") for i in range(8)]
            alice = await h.client("alice")
            await alice.kt.sync()
            proofs = {o.key: h.server._kt_proof(o.key)["vrf"] for o in others}
            writes = []
            real = Store.save_kt_state

            def counting(self, state):
                writes.append(state)
                return real(self, state)

            monkeypatch.setattr(Store, "save_kt_state", counting)
            await alice.kt.sync()                      # nothing new in the log: nothing to write
            assert writes == []
            for nick, proof in proofs.items():
                assert alice.kt.learn_name(nick, proof)
            assert writes == []                        # VRF indexes: written a moment later, together
            alice.kt.flush()
            assert len(writes) == 1 and set(proofs) <= set(writes[0]["names"])
            alice.kt.flush()
            assert len(writes) == 1                    # unchanged: not written again

            # what is evidence is on disk at once
            alice.kt._fail("teste", {"why": "test"})
            assert len(writes) == 2 and writes[-1]["broken"] == "teste"
            with open(os.path.join(home, "cfg", "key_log.json")) as fh:
                assert json.load(fh)[alice.store.server_id]["evidence"][-1]["why"] == "test"
    run(main())


def test_closing_the_client_writes_the_names_learned(home):
    async def main():
        async with Harness(home) as h:
            await h.client("bob")
            alice = await h.client("alice")
            await alice.kt.sync()
            assert alice.kt.learn_name("bob", h.server._kt_proof("bob")["vrf"])
            assert "bob" not in Store(alice.store.server_id).kt_state().get("names", {})   # not yet
            await alice.close()
        assert "bob" in Store(alice.store.server_id).kt_state()["names"]
    run(main())


def test_load_many_users_join_with_few_key_log_writes(home, monkeypatch):
    """30 people join the same channel (as in test_ratelimit's load test): each
    client checks every other one against the key log. Before, key_log.json was
    rewritten for each contact learned and for each recheck (~60 times per
    client), and the whole thing took ~20 s in one process."""
    writes = {"n": 0}
    real = Store.save_kt_state

    def counting(self, state):
        writes["n"] += 1
        return real(self, state)

    monkeypatch.setattr(Store, "save_kt_state", counting)

    async def main():
        async with Harness(home) as h:
            people = [await h.client(f"user{i:02d}") for i in range(30)]
            await asyncio.gather(*(p.join("#lobby") for p in people))
            await until(lambda: all(len(p.channels["#lobby"].recv) == 29 for p in people), timeout=60)
            await until(lambda: all(peer.kt == ktmonitor.OK and not peer.kt_rechecking
                                    for p in people for peer in p.peers.values()), timeout=60)
            assert all(len(p.kt.names) == 30 for p in people)
            assert writes["n"] <= 4 * len(people), writes
    run(main())
