"""Key transparency, phase 1 (docs/adr/0001-transparencia-de-chaves.md): the
Merkle tree of RFC 9162 and the server's public log of nick -> key bindings."""

import os
import sqlite3
import subprocess  # nosec B404 - runs the server itself, fixed arguments
import sys
import time

import pytest
from test_e2e import Harness, run, until

from crptochat import crypto, kt, mailbox, vrf
from crptochat.client import ChatError
from crptochat.protocol import b64d
from crptochat.server import Server
from crptochat.store import Identity


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CRPTOCHAT_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(crypto, "SCRYPT_N", 2 ** 10)
    return tmp_path


# ------------------------------------------------------------------ the tree

# The eight leaves of the reference tests of Certificate Transparency, with
# the roots of every prefix and some of their proofs.
CT_LEAVES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657",
             "606162636465666768696a6b6c6d6e6f"]
CT_ROOTS = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]
H = {
    "96a2": "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
    "5f08": "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
    "6b47": "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
    "bc1a": "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
    "ca85": "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
    "d37e": "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "fac5": "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "6e34": "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "0ebc": "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
}
CT_INCLUSION = {(0, 8): ["96a2", "5f08", "6b47"], (5, 8): ["bc1a", "ca85", "d37e"],
                (2, 3): ["fac5"], (1, 5): ["6e34", "5f08", "bc1a"]}
CT_CONSISTENCY = {(1, 8): ["96a2", "5f08", "6b47"], (6, 8): ["0ebc", "ca85", "d37e"], (2, 5): ["5f08", "bc1a"]}


def ct_tree():
    return kt.Tree([kt.leaf_hash(bytes.fromhex(leaf)) for leaf in CT_LEAVES])


def test_the_tree_matches_the_certificate_transparency_vectors():
    tree = ct_tree()
    assert [tree.root(n).hex() for n in range(9)] == CT_ROOTS
    for (index, size), path in CT_INCLUSION.items():
        proof = tree.inclusion_proof(index, size)
        assert [p.hex() for p in proof] == [H[p] for p in path]
        assert kt.verify_inclusion(tree.leaves[index], index, size, proof, tree.root(size))
    for (old, new), path in CT_CONSISTENCY.items():
        proof = tree.consistency_proof(old, new)
        assert [p.hex() for p in proof] == [H[p] for p in path]
        assert kt.verify_consistency(old, new, tree.root(old), tree.root(new), proof)


def test_every_proof_verifies_and_every_tampered_one_fails():
    """All sizes up to 33 (powers of two and around them), every index and every
    old size: the honest proof verifies; a changed leaf, index, root or proof
    element does not."""
    other = kt.leaf_hash(b"outra chave")
    for size in range(1, 34):
        tree = kt.Tree([kt.leaf_hash(bytes([i])) for i in range(size)])
        root = tree.root()
        for index in range(size):
            proof = tree.inclusion_proof(index)
            assert kt.verify_inclusion(tree.leaves[index], index, size, proof, root)
            assert not kt.verify_inclusion(other, index, size, proof, root)
            assert not kt.verify_inclusion(tree.leaves[index], index, size, proof, other)
            # (the size alone is not checked here: it comes signed together with the root)
            if size > 1:
                assert not kt.verify_inclusion(tree.leaves[index], (index + 1) % size, size, proof, root)
                bad = list(proof)
                bad[0] = other
                assert not kt.verify_inclusion(tree.leaves[index], index, size, bad, root)
                assert not kt.verify_inclusion(tree.leaves[index], index, size, proof[:-1], root)
                assert not kt.verify_inclusion(tree.leaves[index], index, size, proof + [other], root)
        for old in range(size + 1):
            proof = tree.consistency_proof(old)
            assert kt.verify_consistency(old, size, tree.root(old), root, proof)
            if 0 < old < size:
                assert not kt.verify_consistency(old, size, other, root, proof)
                assert not kt.verify_consistency(old, size, tree.root(old), other, proof)
                assert not kt.verify_consistency(old, size, tree.root(old), root, proof[:-1])
                assert not kt.verify_consistency(old, size, tree.root(old), root, [])
                bad = list(proof)
                bad[-1] = other
                assert not kt.verify_consistency(old, size, tree.root(old), root, bad)


def test_a_rewritten_log_is_not_consistent_with_its_past():
    """The core promise: a log that changed an old entry (another key for a nick
    already there) cannot prove that it only grew."""
    honest = kt.Tree([kt.leaf_hash(kt.entry(n, bytes([i]) * 32, 0)) for i, n in enumerate(["alice", "bob", "carol"])])
    old_root = honest.root()
    forked = kt.Tree(honest.leaves)
    forked.leaves[1] = kt.leaf_hash(kt.entry("bob", b"\xee" * 32, 0))     # bob's key swapped
    forked.append(kt.leaf_hash(kt.entry("dave", b"\x04" * 32, 0)))
    assert not kt.verify_consistency(3, 4, old_root, forked.root(), forked.consistency_proof(3))
    grown = kt.Tree(honest.leaves)
    grown.append(kt.leaf_hash(kt.entry("dave", b"\x04" * 32, 0)))
    assert kt.verify_consistency(3, 4, old_root, grown.root(), grown.consistency_proof(3))


def test_entries_and_signed_heads():
    ik = os.urandom(32)
    data = kt.entry("alice", ik, 3 * kt.DAY + 500)
    assert kt.parse_entry(data) == ("alice", ik, 3)              # the day only, not the hour
    for bad in (data[:-1], data + b"\x00", b"kt2" + data[3:], b"", data.replace(b"alice", b"Alice")):
        with pytest.raises(ValueError):
            kt.parse_entry(bad)
    for nick, key in (("Alice", ik), ("", ik), ("alice", ik[:31])):
        with pytest.raises(ValueError):
            kt.entry(nick, key, 0)

    log_key = crypto.ed_generate()
    pub, root = crypto.ed_pub(log_key), os.urandom(32)
    sig = kt.sign_head(log_key, 7, root, 1234)
    assert kt.verify_head(pub, 7, root, 1234, sig)
    assert not kt.verify_head(pub, 8, root, 1234, sig)
    assert not kt.verify_head(pub, 7, os.urandom(32), 1234, sig)
    assert not kt.verify_head(pub, 7, root, 1235, sig)
    assert not kt.verify_head(crypto.ed_pub(crypto.ed_generate()), 7, root, 1234, sig)
    assert not kt.verify_head(pub, 7, root[:31], 1234, sig)


# ---------------------------------------------------------------- the server

def head_of(reply):
    head = reply["head"]
    key, root = b64d(reply["key"], 32), b64d(head["root"], 32)
    assert kt.verify_head(key, head["size"], root, head["ts"], b64d(head["sig"], 64))
    return key, head["size"], root


def check_proof(proof, size, root, nick, ik, vrf_pub):
    """The entry is the nick's: its index is the VRF output of the nick, proven
    with the VRF key the log signed."""
    assert proof["size"] == size
    entry = b64d(proof["entry"])
    output = vrf.verify(vrf_pub, kt.vrf_alpha(nick), b64d(proof["vrf"], vrf.PROOF_LEN))
    assert output is not None
    assert kt.parse_entry(entry)[:2] == (kt.vrf_index(output), ik)
    path = [b64d(p, 32) for p in proof["path"]]
    assert kt.verify_inclusion(kt.leaf_hash(entry), proof["i"], size, path, root)


def test_registrations_go_into_the_signed_log(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            reply = await alice.request({"t": "kt_head"})
            key, size, root = head_of(reply)
            assert size == 1 and key == h.server.kt_public
            # the VRF key comes signed by the log key
            vrf_pub = b64d(reply["vrf"]["key"], 32)
            assert kt.verify_vrf_key(key, vrf_pub, b64d(reply["vrf"]["sig"], 64))
            check_proof((await alice.request({"t": "kt_proof", "nick": "alice"}))["kt"], 1, root,
                        "alice", alice.identity.ik, vrf_pub)

            bob = await h.client("Bob")
            key2, size2, root2 = head_of(await alice.request({"t": "kt_head"}))
            assert (key2, size2) == (key, 2)
            # the log only grew: the new head extends the old one
            path = (await alice.request({"t": "kt_consistency", "old": 1, "new": 2}))["path"]
            assert kt.verify_consistency(1, 2, root, root2, [b64d(p, 32) for p in path])

            # whois and the prekey bundle carry the proof, no extra round trip
            who = await alice.request({"t": "whois", "nick": "bob"})
            check_proof(who["kt"], 2, root2, "bob", bob.identity.ik, vrf_pub)
            await until(lambda: h.server.db.execute(
                "SELECT COUNT(*) FROM onetime_keys WHERE nick_lower='bob'").fetchone()[0] == mailbox.OPK_TARGET)
            bundle = await alice.request({"t": "prekey_bundle", "nick": "bob"})
            check_proof(bundle["kt"], 2, root2, "bob", bob.identity.ik, vrf_pub)

            # what a monitor reads: every entry, in order, for registered accounts only
            entries = await bob.request({"t": "kt_entries", "start": 0})
            assert entries["size"] == 2
            assert [kt.parse_entry(b64d(e))[:2] for e in entries["entries"]] == [
                (name_of(h.server, "alice"), alice.identity.ik), (name_of(h.server, "bob"), bob.identity.ik)]
            # and they do not list the nicks: only VRF indexes
            raw = b"".join(b64d(e) for e in entries["entries"]).lower()
            assert b"alice" not in raw and b"bob" not in raw
            assert (await bob.request({"t": "kt_entries", "start": 1}))["entries"] == entries["entries"][1:]

            ident = Identity("guest", crypto.ed_generate())
            anon = await h.client(crypto.guest_nick(ident.ik), identity=ident, guest=True)
            with pytest.raises(ChatError) as exc:
                await anon.request({"t": "kt_entries", "start": 0})
            assert exc.value.code == "denied"
            assert "kt" not in await alice.request({"t": "whois", "nick": crypto.guest_nick(ident.ik)})
            head_of(await anon.request({"t": "kt_head"}))               # the head itself is for everyone
            assert (await anon.request({"t": "kt_head"}))["head"]["size"] == 2   # anonymous: not in the log
    run(main())


def test_bad_log_requests_are_refused(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await h.client("bob")
            for frame, code in (
                ({"t": "kt_proof", "nick": "ninguem"}, "no_user"),
                ({"t": "kt_proof", "nick": "anon-0123abcd"}, "bad_nick"),
                ({"t": "kt_consistency", "old": 2, "new": 1}, "bad_request"),
                ({"t": "kt_consistency", "old": 0, "new": 3}, "bad_request"),
                ({"t": "kt_consistency", "old": True, "new": 2}, "bad_request"),
                ({"t": "kt_consistency", "old": -1, "new": 2}, "bad_request"),
                ({"t": "kt_consistency", "old": "1", "new": 2}, "bad_request"),
                ({"t": "kt_entries", "start": 3}, "bad_request"),
                ({"t": "kt_entries"}, "bad_request"),
            ):
                with pytest.raises(ChatError) as exc:
                    await alice.request(frame)
                assert exc.value.code == code, frame
            assert (await alice.request({"t": "kt_consistency", "old": 2, "new": 2}))["path"] == []
    run(main())


def old_database(path, users):
    """A registry made by a server from before the log: users, no kt_log."""
    os.makedirs(path, exist_ok=True)
    db = sqlite3.connect(os.path.join(path, "registry.db"))
    db.execute("CREATE TABLE users (nick_lower TEXT PRIMARY KEY, nick TEXT NOT NULL, ik BLOB NOT NULL, "
               "created INTEGER NOT NULL)")
    db.executemany("INSERT INTO users VALUES (?,?,?,?)", [(n.lower(), n, ik, t) for n, ik, t in users])
    db.commit()
    db.close()


def name_of(server, nick):
    """The VRF index that names ``nick`` in the log of ``server``."""
    return kt.vrf_index(vrf.proof_to_hash(server._kt_vrf_proof(nick.lower())))


def log_rows(server):
    return [kt.parse_entry(bytes(r[0]))[:2] for r in server.db.execute("SELECT entry FROM kt_log ORDER BY idx")]


def test_existing_accounts_enter_the_log_once(tmp_path):
    """Upgrading a server puts every account in the log, in registration order;
    starting again changes nothing (same entries, same root, same log key); an
    account added by an older version meanwhile is appended."""
    keys = {n: os.urandom(32) for n in ("carol", "alice", "bob", "dave")}
    path = str(tmp_path / "srv")
    old_database(path, [("Carol", keys["carol"], 300), ("alice", keys["alice"], 100), ("bob", keys["bob"], 200)])

    first = Server(path)
    assert log_rows(first) == [(name_of(first, n), keys[n]) for n in ("alice", "bob", "carol")]
    root, public, vrf_public = first.kt.root(), first.kt_public, first.kt_vrf_public
    first.db.execute("INSERT INTO users (nick_lower, nick, ik, created) VALUES ('dave','dave',?,400)",
                     (keys["dave"],))       # as an older server would: no log entry
    first.db.commit()
    first.db.close()

    second = Server(path)
    assert second.kt_public == public and second.kt_vrf_public == vrf_public    # the same VRF key, kept
    assert log_rows(second) == [(name_of(second, n), keys[n]) for n in ("alice", "bob", "carol", "dave")]
    assert kt.verify_consistency(3, 4, root, second.kt.root(), second.kt.consistency_proof(3))
    root4 = second.kt.root()
    second.db.close()

    third = Server(path)
    assert len(third.kt) == 4 and third.kt.root() == root4 and third.kt_public == public
    assert third.db.execute("SELECT COUNT(*) FROM kt_log").fetchone()[0] == 4
    third.db.close()


def test_a_log_with_a_hole_does_not_start(tmp_path):
    path = str(tmp_path / "srv")
    old_database(path, [(n, os.urandom(32), i) for i, n in enumerate(("alice", "bob", "carol"))])
    Server(path).db.close()
    db = sqlite3.connect(os.path.join(path, "registry.db"))
    db.execute("DELETE FROM kt_log WHERE idx=1")
    db.commit()
    db.close()
    with pytest.raises(RuntimeError, match="buraco"):
        Server(path)


def test_the_banner_shows_the_log_key(tmp_path):
    """A real start prints the fingerprint of the log key, for the operator to
    publish next to the certificate's."""
    data = tmp_path / "srv"
    cmd = [sys.executable, "-m", "crptochat.server", "--data", str(data), "--port", "0", "--no-tls", "--no-stats"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,  # nosec B603
                            env={**os.environ, "PYTHONUNBUFFERED": "1"})
    seen = []
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            seen.append(line.rstrip("\n"))
            if "escutando" in line:
                break
    finally:
        proc.kill()
        proc.wait(10)
    db = sqlite3.connect(str(data / "registry.db"))
    seed = bytes(db.execute("SELECT value FROM meta WHERE key='kt_key'").fetchone()[0])
    db.close()
    fingerprint = kt.key_fingerprint(crypto.ed_pub(crypto.ed_from_seed(seed)))
    text = "\n".join(seen)
    assert "log de chaves: 0 registro(s)" in text and fingerprint in text, text
