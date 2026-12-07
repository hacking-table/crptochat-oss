"""Key transparency, phase 3 (docs/adr/0001-transparencia-de-chaves.md): heads
gossiped inside encrypted messages catch a split view, and the auditor
(python -m crptochat.kt audit) checks and publishes heads."""

import argparse
import asyncio
import json
import os
import time

import pytest
from test_e2e import Harness, run, until

from crptochat import crypto, kt, ktaudit
from crptochat.protocol import b64e
from crptochat.store import Identity


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CRPTOCHAT_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(crypto, "SCRYPT_N", 2 ** 10)
    return tmp_path


def split_view(server, victims, nick, fake_ik, drop_last=False, hide_cosigs=False):
    """The server shows ``victims`` another log, signed with the real log key:
    in theirs, ``nick`` has the key of the attacker (or, with ``drop_last``,
    the newest entry is missing). Everybody else sees the real one."""
    victims = {v.lower() for v in victims}

    def forked():
        rows = [bytes(r[0]) for r in server.db.execute("SELECT entry FROM kt_log ORDER BY idx")]
        if drop_last:
            rows = rows[:-1]
        row = server.db.execute("SELECT entry FROM kt_log WHERE nick_lower=? ORDER BY idx",
                                (nick.lower(),)).fetchone()
        if row:
            real_entry = bytes(row[0])
            name = kt.parse_entry(real_entry)[0]      # the nick (kt1) or its VRF index (kt2), kept as is
            fake = kt.entry_v2(name, fake_ik, 0) if isinstance(name, bytes) else kt.entry(name, fake_ik, 0)
            rows = [fake if e == real_entry else e for e in rows]
        tree = kt.Tree()
        for e in rows:
            tree.append(kt.leaf_hash(e))
        return rows, tree

    real = {name: getattr(server, "_op_" + name) for name in ("kt_head", "kt_consistency", "kt_entries")}

    def victim(sess):
        return sess.nick and sess.nick.lower() in victims

    def head(sess, msg):
        if not victim(sess):
            return real["kt_head"](sess, msg)
        _, tree = forked()
        size, root, ts = len(tree), tree.root(), int(time.time() * 1000)
        reply = {"key": b64e(server.kt_public), "head": {
            "size": size, "root": b64e(root), "ts": ts, "sig": b64e(kt.sign_head(server._kt_key, size, root, ts))}}
        if hasattr(server, "kt_vrf_announce"):
            reply["vrf"] = server.kt_vrf_announce
        if hide_cosigs is False and hasattr(server, "_kt_cosigs"):
            reply["cosigs"] = server._kt_cosigs()
        return reply

    def consistency(sess, msg):
        if not victim(sess):
            return real["kt_consistency"](sess, msg)
        _, tree = forked()
        return {"path": [b64e(p) for p in tree.consistency_proof(msg["old"], msg["new"])]}

    def entries(sess, msg):
        if not victim(sess):
            return real["kt_entries"](sess, msg)
        rows, _ = forked()
        return {"start": msg["start"], "size": len(rows), "entries": [b64e(e) for e in rows[msg["start"]:]]}

    server._op_kt_head, server._op_kt_consistency, server._op_kt_entries = head, consistency, entries


def heads_in(h, kind="direct"):
    """How many frames of this kind went by: the head itself is encrypted, the server cannot see it."""
    return sum(f'"t": "{kind}"' in frame for frame in h.wire)


def test_a_split_view_is_caught_by_a_head_inside_a_message(home):
    async def main():
        async with Harness(home) as h:
            await h.client("bob")
            carol = await h.client("carol")
            fake = crypto.ed_pub(crypto.ed_generate())
            split_view(h.server, {"alice"}, "bob", fake)
            alice = await h.client("alice")
            await alice.kt.sync()
            await carol.kt.sync()
            assert alice.kt.usable and alice.kt.head["size"] == carol.kt.head["size"] == 3
            alice.kt.learn_from("bob", (await alice.request({"t": "kt_proof", "nick": "bob"}))["kt"])
            assert alice.kt._first("bob")[1] == fake                   # alice's log lies, consistently

            await carol.send_dm("alice", "oi")
            await until(lambda: alice.kt.broken is not None)
            assert "visão dividida" in alice.kt.broken and "carol" in alice.kt.broken
            proof = alice.kt.evidence[-1]
            assert proof["mine"]["size"] == proof["theirs"]["size"] and proof["mine"]["root"] != proof["theirs"]["root"]
            # both heads carry the log's signature: it is proof, nobody has to be believed
            for side in ("mine", "theirs"):
                head = alice.kt._parse_head(proof[side])
                assert kt.verify_head(h.server.kt_public, head["size"], head["root"], head["ts"], head["sig"])
            assert any("visão dividida" in d["text"] for k, d in alice.events if k == "kt_alert")
            # and the gossip went encrypted: no frame the server saw has the field in clear
            # (the field name with its quotes: base64 bodies can contain the three letters)
            assert not any('"kth"' in frame for frame in h.wire)

            # the other side catches it too, from alice's reply
            await alice.send_dm("carol", "oi")
            await until(lambda: carol.kt.broken is not None)
    run(main())


def test_a_log_hidden_from_someone_is_caught(home):
    async def main():
        async with Harness(home) as h:
            await h.client("bob")
            carol = await h.client("carol")
            dave = await h.client("dave")
            # dave is shown a log without the last entry (it would expose a fake key)
            split_view(h.server, {"dave"}, "nobody", b"\0" * 32, drop_last=True)
            await dave.kt.reset()
            await dave.kt.sync()
            await carol.kt.sync()
            assert dave.kt.head["size"] == carol.kt.head["size"] - 1
            await carol.send_dm("dave", "oi")
            await until(lambda: dave.kt.broken is not None)
            assert "já assinou 3 entradas" in dave.kt.broken
    run(main())


def test_consistent_heads_raise_nothing_and_go_out_once(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            bob = await h.client("bob")
            await alice.kt.sync()
            await bob.kt.sync()
            sent = []
            real = alice._attach_head

            def spy(payload, target, text):
                real(payload, target, text)
                sent.append("kth" in payload)
            alice._attach_head = spy
            for text in ("um", "dois", "três"):
                await alice.send_dm("bob", text)
            await until(lambda: len([d for k, d in bob.events if k == "message"]) == 3)
            assert sent[0] and not any(sent[1:])            # once per contact, then once an hour
            assert bob.kt.usable and not bob.kt.evidence
            # an older head (from before carol registered) is a prefix of the current one: fine
            old = {"key": b64e(bob.kt.key), **bob.kt._dump_head(bob.kt.head)}
            await h.client("carol")
            await bob.kt.sync()
            assert await bob.kt.compare(old, "teste") is None and bob.kt.usable
            # a long message goes without the head
            alice.kt._gossiped.clear()
            await alice.send_dm("bob", "x" * 3000)
            assert sent[-1] is False
    run(main())


def test_channel_messages_carry_the_head_too(home):
    async def main():
        async with Harness(home) as h:
            await h.client("bob")
            carol = await h.client("carol")
            split_view(h.server, {"alice"}, "bob", crypto.ed_pub(crypto.ed_generate()))
            alice = await h.client("alice")
            await alice.kt.sync()
            await carol.kt.sync()
            await alice.join("#lobby")
            await carol.join("#lobby")
            await until(lambda: "carol" in alice.channels["#lobby"].members
                        and "alice" in carol.channels["#lobby"].members)
            await until(lambda: "carol" in alice.channels["#lobby"].recv)
            carol.send_message("#lobby", "bom dia")
            await until(lambda: alice.kt.broken is not None)
            assert "visão dividida" in alice.kt.broken
    run(main())


def test_heads_that_prove_nothing_are_not_evidence(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await alice.kt.sync()
            head = {"key": b64e(alice.kt.key), **alice.kt._dump_head(alice.kt.head)}
            # a forged signature: anybody could write that
            forged = dict(head, root=b64e(b"\1" * 32))
            assert await alice.kt.compare(forged, "mallory") is None and alice.kt.usable
            # another log key: a warning (the peer may be on another server), never proof
            other = crypto.ed_generate()
            size, root, ts = 5, b"\2" * 32, 1
            theirs = {"key": b64e(crypto.ed_pub(other)), "size": size, "root": b64e(root), "ts": ts,
                      "sig": b64e(kt.sign_head(other, size, root, ts))}
            assert await alice.kt.compare(theirs, "mallory") is None and alice.kt.usable
            assert any("OUTRA chave do log" in d["text"] for k, d in alice.events if k == "system")
            for junk in (None, "x", {}, {"key": "!!"}, {**head, "size": -1}):
                assert await alice.kt.compare(junk if isinstance(junk, dict) else {}, "x") is None
            # and one peer cannot make us ask the server over and over
            calls = []

            async def counted(data, who):
                calls.append(who)
            alice.kt.compare = counted
            for _ in range(5):
                alice.kt.heard("bob", head)
            await until(lambda: calls)
            await asyncio.sleep(0.05)
            assert calls == ["bob (numa mensagem cifrada)"]
    run(main())


def audit_args(port, **kw):
    base = {"server": f"127.0.0.1:{port}", "heads": None, "compare": [], "every": 0, "nick": None,
            "key_dir": None, "pin": None, "no_tls": True, "timeout": 10}
    return argparse.Namespace(**{**base, **kw})


def test_the_auditor_publishes_and_compares_heads(home, capsys):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await h.client("bob")
            heads = home / "cabecas.jsonl"
            assert await ktaudit.Auditor(audit_args(h.port, heads=str(heads))).run() == 0
            await h.client("carol")
            assert await ktaudit.Auditor(audit_args(h.port, heads=str(heads))).run() == 0
            lines = [json.loads(x) for x in heads.read_text().splitlines()]
            assert [x["size"] for x in lines] == [2, 3]
            assert all(x["key"] == b64e(h.server.kt_public) for x in lines)
            out = capsys.readouterr().out
            assert "anônimo" in out and kt.key_fingerprint(h.server.kt_public) in out

            # a client compares a published file the same way it compares gossip
            await alice.kt.sync()
            for who, data in ktaudit.read_heads(str(heads)):
                assert await alice.kt.compare(data, who) is None

            # a registered account reads every entry
            ident = Identity.create("auditor", "senha-do-auditor", str(home / "chaves"))
            await h.client("auditor", identity=ident)
            os.environ["CRPTOCHAT_PASSPHRASE"] = "senha-do-auditor"
            try:
                args = audit_args(h.port, nick="auditor", key_dir=str(home / "chaves"))
                assert await ktaudit.Auditor(args).run() == 0
            finally:
                del os.environ["CRPTOCHAT_PASSPHRASE"]
            assert "4 entradas conferidas" in capsys.readouterr().out

    run(main())


def test_the_auditor_exits_with_2_on_a_split_view(home, capsys):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await h.client("bob")
            # what alice saw, published from another network (the same fields as the gossip)
            await alice.kt.sync()
            published = home / "de-outra-rede.jsonl"
            published.write_text(json.dumps({"key": b64e(alice.kt.key), **alice.kt._dump_head(alice.kt.head)}) + "\n")
            # from now on the server signs another log (same size) for whoever is not alice or bob
            real_head = h.server._op_kt_head
            fork = kt.Tree()
            for leaf in (b"\3" * 32, b"\4" * 32):
                fork.append(leaf)
            size, root, ts = 2, fork.root(), int(time.time() * 1000)
            forged = {"size": size, "root": b64e(root), "ts": ts,
                      "sig": b64e(kt.sign_head(h.server._kt_key, size, root, ts))}

            def head(sess, msg):
                if sess.nick and sess.nick.startswith("anon-"):
                    return {"key": b64e(h.server.kt_public), "head": forged}
                return real_head(sess, msg)
            h.server._op_kt_head = head
            code = await ktaudit.Auditor(audit_args(h.port, compare=[str(published)])).run()
            assert code == 2
            out = capsys.readouterr().out
            assert "visão dividida" in out and "evidência" in out
    run(main())


def test_the_auditor_command_line(home, capsys):
    with pytest.raises(SystemExit):
        ktaudit.main(["audit", "127.0.0.1:1", "--compare", str(home / "nao-existe.jsonl")])
    assert ktaudit.main(["audit", "127.0.0.1:1", "--no-tls", "--timeout", "1"]) == 1          # nobody there
    assert "não conectou" in capsys.readouterr().out
    assert ktaudit.parse_server("exemplo.org") == ("exemplo.org", ktaudit.DEFAULT_PORT)
    assert ktaudit.parse_server("exemplo.org:9") == ("exemplo.org", 9)
