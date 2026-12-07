"""Key transparency, phase 5b (docs/adr/0001-transparencia-de-chaves.md): the log
names each nick by a VRF index (ECVRF-EDWARDS25519-SHA512-TAI, RFC 9381), so
reading it does not hand out the list of users, and the server still cannot
point a nick at an entry that is not its own."""

import os

import pytest
from test_e2e import Harness, run, until
from test_kt import old_database

from crptochat import crypto, kt, ktmonitor, vrf
from crptochat.protocol import b64d, b64e
from crptochat.server import Refuse, Server
from crptochat.store import Identity


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CRPTOCHAT_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(crypto, "SCRYPT_N", 2 ** 10)
    return tmp_path


def alerts(client):
    return [d["text"] for k, d in client.events if k == "kt_alert"]


# ------------------------------------------------------------------ the VRF itself

# RFC 9381, appendix B.3 (ECVRF-EDWARDS25519-SHA512-TAI): sk, pk, alpha, pi, beta
VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f26f8a57ccaed74ee1b190bed1f479d97"
     "27d2d0f9b005a6e456a35d4fb0daab1268a1b0db10836d9826a528ca76567805",
     "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff66b71dda49d2de59d03450451af02679"
     "8e8f81cd2e333de5cdf4f3e140fdd8ae"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "f3141cd382dc42909d19ec5110469e4feae18300e94f304590abdced48aed5933bf0864a62558b3ed7f2fea45c92a465"
     "301b3bbf5e3e54ddf2d935be3b67926da3ef39226bbc355bdc9850112c8f4b02",
     "eb4440665d3891d668e7e0fcaf587f1b4bd7fbfe99d0eb2211ccec90496310eb5e33821bc613efb94db5e5b54c70a848"
     "a0bef4553a41befc57663b56373a5031"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "9bc0f79119cc5604bf02d23b4caede71393cedfbb191434dd016d30177ccbf8096bb474e53895c362d8628ee9f9ea3c0"
     "e52c7a5c691b6c18c9979866568add7a2d41b00b05081ed0f58ee5e31b3a970e",
     "645427e5d00c62a23fb703732fa5d892940935942101e456ecca7bb217c61c452118fec1219202a0edcf038bb6373241"
     "578be7217ba85a2687f7a0310b2df19f"),
]


@pytest.mark.parametrize("sk,pk,alpha,pi,beta", VECTORS)
def test_the_vrf_matches_rfc_9381(sk, pk, alpha, pi, beta):
    sk, pk, alpha, pi, beta = (bytes.fromhex(x) for x in (sk, pk, alpha, pi, beta))
    assert vrf.public_key(sk) == pk
    assert vrf.prove(sk, alpha) == pi
    assert vrf.proof_to_hash(pi) == beta
    assert vrf.verify(pk, alpha, pi) == beta


def test_a_vrf_proof_only_holds_for_its_key_and_input():
    seed = os.urandom(32)
    pk = vrf.public_key(seed)
    proof = vrf.prove(seed, b"alice")
    assert vrf.verify(pk, b"alice", proof) == vrf.proof_to_hash(proof)
    assert vrf.verify(pk, b"alicf", proof) is None                       # another nick
    assert vrf.verify(vrf.public_key(os.urandom(32)), b"alice", proof) is None   # another key
    for i in range(vrf.PROOF_LEN):                                         # any flipped byte
        bad = bytearray(proof)
        bad[i] ^= 1
        assert vrf.verify(pk, b"alice", bytes(bad)) is None, i
    assert vrf.verify(pk, b"alice", proof[:-1]) is None
    assert vrf.verify(pk, b"alice", proof + b"\0") is None
    # s >= q: the same proof with s + q must not pass
    s = int.from_bytes(proof[48:], "little") + vrf.Q
    if s < 2 ** 256:
        assert vrf.verify(pk, b"alice", proof[:48] + s.to_bytes(32, "little")) is None
    # a public key of small order would let the server "prove" any output it likes:
    # with the identity as key and as Gamma, u = s*B and v = s*H do not depend on c
    zero = vrf.encode_point(vrf.IDENTITY)
    s = int.from_bytes(os.urandom(31), "little")
    h = vrf._encode_to_curve(zero, b"alice")
    c = vrf._challenge(vrf.IDENTITY, h, vrf.IDENTITY, vrf._mul(s, vrf.B), vrf._mul(s, h))
    forged = zero + c.to_bytes(16, "little") + s.to_bytes(32, "little")
    assert vrf.verify(zero, b"alice", forged) is None
    assert vrf.verify(zero, b"alice", proof) is None
    assert vrf.verify(b"\xff" * 32, b"alice", proof) is None                # not a point
    # different nicks, different (and unpredictable) outputs
    assert vrf.proof_to_hash(vrf.prove(seed, b"bob")) != vrf.proof_to_hash(proof)


# --------------------------------------------------------------- the entry format

def test_kt2_entries_and_the_signed_vrf_key():
    index, ik = os.urandom(kt.INDEX_LEN), os.urandom(32)
    data = kt.entry_v2(index, ik, 5 * kt.DAY + 1)
    assert kt.parse_entry(data) == (index, ik, 5)
    assert kt.entry_key(index) == "vrf:" + index.hex() and kt.entry_key("alice") == "alice"
    for bad in (data[:-1], data + b"\0", b"kt3" + data[3:]):
        with pytest.raises(ValueError):
            kt.parse_entry(bad)
    for bad_index, bad_ik in ((index[:31], ik), (index, ik[:31])):
        with pytest.raises(ValueError):
            kt.entry_v2(bad_index, bad_ik, 0)
    # the old and the new format never read as each other
    assert kt.parse_entry(kt.entry("alice", ik, 0))[0] == "alice"

    log_key = crypto.ed_generate()
    pub, vrf_pub = crypto.ed_pub(log_key), vrf.public_key(os.urandom(32))
    sig = kt.sign_vrf_key(log_key, vrf_pub)
    assert kt.verify_vrf_key(pub, vrf_pub, sig)
    assert not kt.verify_vrf_key(pub, vrf.public_key(os.urandom(32)), sig)
    assert not kt.verify_vrf_key(crypto.ed_pub(crypto.ed_generate()), vrf_pub, sig)
    # not interchangeable with a head signature over the same bytes
    assert not kt.verify_head(pub, 0, vrf_pub, 0, sig)


# ------------------------------------------------------------------- the server

def test_the_server_keeps_one_vrf_key_and_caches_the_proofs(tmp_path, monkeypatch):
    path = str(tmp_path / "srv")
    old_database(path, [("alice", os.urandom(32), 1)])
    first = Server(path)
    public = first.kt_vrf_public
    proof = first._kt_vrf_proof("alice")
    assert first.db.execute("SELECT COUNT(*) FROM kt_vrf").fetchone()[0] == 1
    first.db.close()

    def no_more(*_):
        raise AssertionError("proof computed again")

    monkeypatch.setattr(vrf, "prove", no_more)
    second = Server(path)
    assert second.kt_vrf_public == public
    assert second._kt_vrf_proof("alice") == proof                 # from the cache
    assert second._kt_proof("alice")["vrf"] == b64e(proof)
    assert vrf.verify(public, kt.vrf_alpha("alice"), proof) is not None
    second.db.close()


# ------------------------------------------------------------------- the client

async def synced(client):
    await client.kt.sync()
    assert client.kt.usable


def test_a_contact_met_without_whois_is_looked_up(home):
    """A contact met in a channel (no whois, so no VRF proof yet): the client asks
    for the VRF proof of the nick before saying anything about the log."""
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            bob = await h.client("bob")
            await synced(alice)
            assert alice.kt.status("bob", bob.identity.ik) == ktmonitor.LOOKUP
            await bob.join("#lobby")
            await alice.join("#lobby")
            await until(lambda: "bob" in alice.peers and alice.peers["bob"].kt == ktmonitor.OK)
            assert not any('"t": "whois"' in f for f in h.wire)
            assert any('"t": "kt_proof"' in f and '"bob"' in f for f in h.wire)
            assert "bob" in alice.kt.names and not alerts(alice)
    run(main())


def test_a_server_that_hides_the_vrf_proof_leaves_the_key_unconfirmed(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            bob = await h.client("bob")
            await synced(alice)

            real = h.server._kt_proof

            def without_vrf(nick_lower):
                proof = real(nick_lower)
                proof.pop("vrf", None)
                return proof

            def refuse(sess, msg):
                raise Refuse("no_user", "não está no log")

            h.server._kt_proof = without_vrf          # whois without the VRF proof
            h.server._op_kt_proof = refuse            # and no VRF proof on request either
            await bob.send_dm("alice", "oi")
            await until(lambda: "bob" in alice.peers and alice.peers["bob"].kt == ktmonitor.MISSING)
            assert any("não está no log de chaves" in d["text"] for k, d in alice.events if k == "system")
    run(main())


def lend_entry(server, nick, other):
    """The server answers for ``nick`` with the entry and VRF proof of ``other``."""
    real = server._kt_proof

    def lying(nick_lower):
        return real(other if nick_lower == nick else nick_lower)

    server._kt_proof = lying


def wear(server, nick, identity):
    """The server hands out ``identity`` (an account of its own) as ``nick``."""
    dh = crypto.x_pub(crypto.x_generate())
    sess = server.sessions[nick]
    record = {"nick": sess.nick, "ik": b64e(identity.ik), "dh": b64e(dh),
              "dh_sig": b64e(crypto.sign(identity.key, crypto.dh_message(sess.nick, dh)))}
    sess.public = lambda: dict(record)


def test_the_server_cannot_pass_off_another_entry_as_the_nicks(home):
    """The attacker registers an account of its own (so its key IS in the log) and
    hands that key out as bob's, with mallory's entry and VRF proof. The proof is
    for another nick: the key is not taken as bob's."""
    async def main():
        async with Harness(home) as h:
            await h.client("bob")
            mallory = await h.client("mallory")
            wear(h.server, "bob", mallory.identity)
            lend_entry(h.server, "bob", "mallory")
            alice = await h.client("alice")
            await synced(alice)
            peer = await alice.resolve("bob")
            await until(lambda: peer.kt != ktmonitor.UNCHECKED and not peer.kt_rechecking)
            assert peer.kt == ktmonitor.MISSING
            assert "bob" not in alice.kt.names

            # the same for an anonymous session, which checks only the proof
            ident = Identity("guest", crypto.ed_generate())
            anon = await h.client(crypto.guest_nick(ident.ik), identity=ident, guest=True)
            await anon.kt.sync()
            peer = await anon.resolve("bob")
            assert peer.kt == ktmonitor.MISSING
    run(main())


def test_an_anonymous_session_checks_a_kt2_entry(home):
    async def main():
        async with Harness(home) as h:
            await h.client("bob")
            ident = Identity("guest", crypto.ed_generate())
            anon = await h.client(crypto.guest_nick(ident.ik), identity=ident, guest=True)
            await anon.kt.sync()
            assert anon.kt.vrf_key == h.server.kt_vrf_public
            peer = await anon.resolve("bob")
            assert peer.kt == ktmonitor.OK and anon.kt.names["bob"]
    run(main())


def test_the_vrf_key_is_pinned_and_must_be_signed(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await synced(alice)
            assert alice.kt.vrf_key == h.server.kt_vrf_public
            # another VRF key, correctly signed by the log key: it could renumber everybody
            other = vrf.public_key(os.urandom(32))
            h.server.kt_vrf_announce = {"key": b64e(other), "sig": b64e(kt.sign_vrf_key(h.server._kt_key, other))}
            await alice.kt.sync()
            assert alice.kt.broken == "a chave do VRF do log mudou"

            bob = await h.client("bob")
            h.server.kt_vrf_announce = {"key": b64e(other), "sig": b64e(bytes(64))}
            await bob.kt.sync()
            assert "não está assinada" in bob.kt.broken
    run(main())


def test_a_log_from_before_the_vrf_keeps_working_and_a_second_entry_is_caught(home):
    """A server upgraded from phase 1: its entries name nicks (kt1), new ones are
    kt2. Both are read; a kt2 entry with another key for a kt1 nick is a second
    entry, seen by the owner and by whoever looked the nick up."""
    async def main():
        path = str(home / "srv")
        carol_id = Identity.create("carol", "pw")
        old_database(path, [("carol", carol_id.ik, 1)])
        srv = Server(path)                    # writes carol's entry; make it a phase-1 one
        srv.db.execute("UPDATE kt_log SET entry=? WHERE nick_lower='carol'", (kt.entry("carol", carol_id.ik, 1),))
        srv.db.execute("DELETE FROM kt_vrf")
        srv.db.commit()
        srv.db.close()

        async with Harness(home) as h:
            assert kt.parse_entry(bytes(h.server.db.execute(
                "SELECT entry FROM kt_log WHERE idx=0").fetchone()[0]))[0] == "carol"
            carol = await h.client("carol", identity=carol_id)
            alice = await h.client("alice")
            await synced(carol)
            await synced(alice)
            assert isinstance(kt.parse_entry(bytes(h.server.db.execute(
                "SELECT entry FROM kt_log WHERE idx=1").fetchone()[0]))[0], bytes)   # alice: kt2
            assert not alerts(carol) and not alerts(alice)
            peer = await alice.resolve("carol")
            assert peer.kt == ktmonitor.OK and alice.kt.entry_index("carol") == 0

            # the server now publishes another key for carol, under her VRF index
            h.server._kt_publish(h.server._kt_record("carol", crypto.ed_pub(crypto.ed_generate()), 0))
            h.server.db.commit()
            await synced(carol)
            await synced(alice)
            assert any("OUTRA chave para o seu nick" in a for a in alerts(carol))
            assert any("duas chaves para carol" in a for a in alerts(alice))
            assert alice.kt.status("carol", carol_id.ik) == ktmonitor.OK     # the first one counts
    run(main())
