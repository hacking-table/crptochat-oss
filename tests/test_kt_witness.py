"""Key transparency, phase 5 (docs/adr/0001-transparencia-de-chaves.md):
witnesses cosign the heads they checked; the server keeps and serves the
cosignatures of the witnesses its operator configured; a client that trusts a
witness refuses a log that does not extend what the witness saw."""

import argparse
import json
import os
import time

import pytest
from test_e2e import Harness, run
from test_kt_gossip import split_view

from crptochat import crypto, kt, ktaudit
from crptochat.client import ChatError
from crptochat.protocol import b64d, b64e
from crptochat.server import Server
from crptochat.server import main as server_main


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CRPTOCHAT_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(crypto, "SCRYPT_N", 2 ** 10)
    return tmp_path


def cosign_frame(server, witness, size=None, ts=None, root=None):
    size = server.kt_head["size"] if size is None else size
    root = server.kt.root(size) if root is None else root
    ts = int(time.time() * 1000) if ts is None else ts
    return {"t": "kt_cosign", "witness": b64e(crypto.ed_pub(witness)), "size": size, "root": b64e(root),
            "ts": ts, "sig": b64e(kt.cosign(witness, server.kt_public, size, root, ts))}


def test_cosignatures_are_signed_over_the_log_key_size_and_root():
    log, witness = crypto.ed_generate(), crypto.ed_generate()
    lk, wk = crypto.ed_pub(log), crypto.ed_pub(witness)
    root = b"\1" * 32
    sig = kt.cosign(witness, lk, 3, root, 10)
    assert kt.verify_cosign(wk, lk, 3, root, 10, sig)
    for args in ((wk, lk, 4, root, 10), (wk, lk, 3, b"\2" * 32, 10), (wk, lk, 3, root, 11),
                 (wk, crypto.ed_pub(crypto.ed_generate()), 3, root, 10), (lk, lk, 3, root, 10)):
        assert not kt.verify_cosign(*args, sig)
    # a cosignature is not a head signature, and the other way round
    assert not kt.verify_head(wk, 3, root, 10, sig)
    assert not kt.verify_cosign(wk, lk, 3, root, 10, kt.sign_head(witness, 3, root, 10))
    assert not kt.verify_cosign(wk, b"short", 3, root, 10, sig)


def test_the_server_keeps_only_configured_and_valid_cosignatures(home):
    async def main():
        async with Harness(home) as h:
            good, other = crypto.ed_generate(), crypto.ed_generate()
            h.server.kt_witnesses = {crypto.ed_pub(good)}
            alice = await h.client("alice")
            await h.client("bob")
            assert (await alice.request({"t": "kt_head"}))["cosigs"] == []

            for frame, code in (
                (cosign_frame(h.server, other), "denied"),                              # not configured
                ({**cosign_frame(h.server, good), "sig": b64e(bytes(64))}, "bad_request"),
                (cosign_frame(h.server, good, size=3, root=b"\0" * 32), "bad_request"),  # beyond the log
                (cosign_frame(h.server, good, root=b"\5" * 32), "bad_request"),        # not this log's root
                ({**cosign_frame(h.server, good), "witness": "!!"}, "bad_request"),
                ({**cosign_frame(h.server, good), "size": "2"}, "bad_request"),
            ):
                with pytest.raises(ChatError) as exc:
                    await alice.request(frame)
                assert exc.value.code == code, frame

            first = cosign_frame(h.server, good, size=1, ts=1000)
            await alice.request(first)
            cosigs = (await alice.request({"t": "kt_head"}))["cosigs"]
            assert [(c["witness"], c["size"], c["ts"]) for c in cosigs] == [(first["witness"], 1, 1000)]
            # older or replayed cosignatures cannot replace a newer one
            for stale in (first, cosign_frame(h.server, good, size=1, ts=999)):
                with pytest.raises(ChatError):
                    await alice.request(stale)
            await alice.request(cosign_frame(h.server, good, size=2, ts=2000))
            # a witness the operator removes is no longer served
            h.server.kt_witnesses = set()
            assert (await alice.request({"t": "kt_head"}))["cosigs"] == []
    run(main())


def test_the_server_option_and_the_table_survive_a_restart(home, monkeypatch):
    witness = crypto.ed_generate()
    server = Server(str(home / "srv"), kt_witnesses=[crypto.ed_pub(witness)])
    size, root, ts = 0, server.kt.root(0), 5
    server.db.execute("INSERT INTO kt_cosigs VALUES (?,?,?,?,?)",
                      (crypto.ed_pub(witness), size, root, ts, kt.cosign(witness, server.kt_public, size, root, ts)))
    server.db.commit()
    server.db.close()
    again = Server(str(home / "srv"), kt_witnesses=[crypto.ed_pub(witness)])    # migration is idempotent
    assert len(again._kt_cosigs()) == 1
    again.db.close()
    with pytest.raises(SystemExit):
        server_main(["--kt-witness", "não é base64", "--data", str(home / "x")])


def test_a_client_that_trusts_a_witness_catches_a_log_the_witness_did_not_see(home):
    async def main():
        async with Harness(home) as h:
            witness = crypto.ed_generate()
            h.server.kt_witnesses = {crypto.ed_pub(witness)}
            await h.client("bob")
            carol = await h.client("carol")
            await carol.request(cosign_frame(h.server, witness))   # the witness saw the real log (2 entries)

            fake = crypto.ed_pub(crypto.ed_generate())
            split_view(h.server, {"alice"}, "bob", fake)
            alice = await h.client("alice")
            alice.kt.add_witness(crypto.ed_pub(witness))
            await alice.kt.sync()
            assert alice.kt.broken and "testemunha" in alice.kt.broken
            proof = alice.kt.evidence[-1]
            assert proof["witness"] == b64e(crypto.ed_pub(witness)) and proof["cosigned"]["size"] == 2

            # hiding the cosignatures does not help: the head is then unwitnessed, and alice is told
            erin = await h.client("erin")
            await erin.kt.sync()          # waits for the read the client does when it connects
            split_view(h.server, {"erin"}, "bob", fake, hide_cosigs=True)
            await erin.kt.reset()
            erin.kt.add_witness(crypto.ed_pub(witness))
            await erin.kt.sync()
            assert erin.kt.unwitnessed and not erin.kt.broken
            assert any("testemunha(s) cossinaram" in d["text"] for k, d in erin.events if k == "system")

            # without the witness, alice would have seen nothing (that is phase 3's gossip job)
            dave = await h.client("dave")
            await dave.kt.sync()
            split_view(h.server, {"dave"}, "bob", fake)
            await dave.kt.reset()
            await dave.kt.sync()
            assert dave.kt.usable
    run(main())


def test_a_witnessed_log_is_fine_and_a_missing_quorum_is_shown(home):
    async def main():
        async with Harness(home) as h:
            w1, w2 = crypto.ed_generate(), crypto.ed_generate()
            h.server.kt_witnesses = {crypto.ed_pub(w1), crypto.ed_pub(w2)}
            alice = await h.client("alice")
            await h.client("bob")
            await alice.request(cosign_frame(h.server, w1, size=1))   # an older head: alice's must extend it
            alice.kt.add_witness(crypto.ed_pub(w1))
            alice.kt.add_witness(crypto.ed_pub(w2))
            assert not alice.kt.add_witness(crypto.ed_pub(w1))
            await alice.kt.sync()
            assert alice.kt.usable and len(alice.kt.witnessed) == 1 and not alice.kt.unwitnessed
            alice.kt.set_quorum(2)
            await alice.kt.sync()
            assert alice.kt.unwitnessed and alice.kt.usable
            assert any("só 1 de 2 testemunha" in d["text"] for k, d in alice.events if k == "system")
            await alice.request(cosign_frame(h.server, w2))
            await alice.kt.sync()
            assert not alice.kt.unwitnessed
            with pytest.raises(ValueError):
                alice.kt.set_quorum(3)

            # a stale cosignature does not count
            h.server.db.execute("UPDATE kt_cosigs SET ts=?, sig=? WHERE witness=?",
                                (1, kt.cosign(w2, h.server.kt_public, 2, h.server.kt.root(2), 1),
                                 crypto.ed_pub(w2)))
            await alice.kt.sync()
            assert alice.kt.unwitnessed and alice.kt.usable

            # a cosignature the server garbled is just not counted
            h.server.db.execute("UPDATE kt_cosigs SET sig=? WHERE witness=?", (bytes(64), crypto.ed_pub(w1)))
            await alice.kt.sync()
            assert alice.kt.witnessed == [] and alice.kt.usable

            # the witnesses survive a reset of the log (they are the user's choice)
            await alice.kt.reset()
            assert len(alice.kt.witnesses) == 2 and alice.kt.quorum == 2
            assert alice.kt.remove_witness(crypto.ed_pub(w2)) and alice.kt.quorum == 1
    run(main())


def witness_args(port, key_file, **kw):
    base = {"server": f"127.0.0.1:{port}", "heads": None, "compare": [], "every": 0, "nick": None,
            "key_dir": None, "pin": None, "no_tls": True, "timeout": 10, "key": str(key_file)}
    return argparse.Namespace(**{**base, **kw})


def test_the_witness_command_cosigns_what_it_checked(home, capsys):
    key_file = home / "testemunha" / "witness.key"
    assert ktaudit.main(["witness", "key", "--key", str(key_file)]) == 0
    public = capsys.readouterr().out.split("\n")[1]
    assert oct(os.stat(key_file).st_mode & 0o777) == "0o600"
    assert ktaudit.main(["witness", "key", "--key", str(key_file)]) == 0      # same key the second time
    assert capsys.readouterr().out.split("\n")[1] == public
    with pytest.raises(SystemExit):
        ktaudit.main(["witness", "run", "127.0.0.1:1", "--key", str(home / "nao-existe.key")])

    async def main():
        async with Harness(home) as h:
            h.server.kt_witnesses = {b64d(public, 32)}
            alice = await h.client("alice")
            key = ktaudit.load_witness_key(str(key_file))
            assert await ktaudit.Witness(witness_args(h.port, key_file), key).run() == 0
            cosigs = (await alice.request({"t": "kt_head"}))["cosigs"]
            assert [(c["witness"], c["size"]) for c in cosigs] == [(public, 1)]
            alice.kt.add_witness(b64d(public, 32))
            await alice.kt.sync()
            assert alice.kt.witnessed and alice.kt.usable

            # the server rewrites its log: the witness refuses to cosign it and exits with 2
            await h.client("bob")
            h.server.db.execute("UPDATE kt_log SET entry=? WHERE idx=0",
                                (kt.entry("alice", crypto.ed_pub(crypto.ed_generate()), 0),))
            h.server._kt_open()
            assert await ktaudit.Witness(witness_args(h.port, key_file), key).run() == 2
            assert json.loads(json.dumps((await alice.request({"t": "kt_head"}))["cosigs"]))[0]["size"] == 1
    run(main())


def test_a_reset_waits_for_a_read_in_progress(home):
    """/log reset while the client is reading the log must not mix the two states."""
    async def main():
        import asyncio
        async with Harness(home) as h:
            alice = await h.client("alice")
            for nick in ("bob", "carol", "dave"):
                await h.client(nick)
            await alice.kt.sync()
            await alice.kt.reset()
            real = alice.request

            async def slow(frame, *a, **kw):
                if frame.get("t") == "kt_entries":
                    await asyncio.sleep(0.2)
                return await real(frame, *a, **kw)
            alice.request = slow
            reading = asyncio.create_task(alice.kt.sync())
            await asyncio.sleep(0.05)                 # the read is waiting for the entries
            await alice.kt.reset()
            await reading
            alice.request = real
            await alice.kt.sync()
            assert alice.kt.usable and alice.kt.pos == alice.kt.head["size"] == 4
    run(main())


def test_the_interface_manages_witnesses(home):
    from test_tui_features import World, lines, type_line
    from test_tui_features import until as ui_until

    async def main():
        world = World(home)
        app = await world.start()
        witness = crypto.ed_generate()
        public = b64e(crypto.ed_pub(witness))
        world.server.kt_witnesses = {crypto.ed_pub(witness)}
        async with app.run_test(size=(140, 40)) as pilot:
            await ui_until(pilot, lambda: app.client.online and app.client.kt.complete)
            await type_line(pilot, "/log testemunha add " + public)
            await ui_until(pilot, lambda: any("adicionada" in ln for ln in lines(app)))
            await ui_until(pilot, lambda: any("só 0 de 1 testemunha" in ln for ln in lines(app)))
            peer = await world.peer("bob")
            await peer.request(cosign_frame(world.server, witness))
            await app.client.kt.sync()
            await type_line(pilot, "/log")
            await ui_until(pilot, lambda: any("testemunhas: 1 de 1" in ln for ln in lines(app)))
            assert any("cossinou 2 registro(s)" in ln for ln in lines(app))
            await type_line(pilot, "/log quorum 2")
            await ui_until(pilot, lambda: any("uso: /log quorum N" in ln for ln in lines(app)))
            await type_line(pilot, "/log testemunha add zzz")
            await ui_until(pilot, lambda: any("chave de testemunha inválida" in ln for ln in lines(app)))
            await type_line(pilot, "/log testemunha del " + public)
            await ui_until(pilot, lambda: any("removida" in ln for ln in lines(app)))
            assert app.client.kt.witnesses == []
        await world.stop()
    run(main())
