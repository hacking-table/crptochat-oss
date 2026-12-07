"""Key transparency, phase 2 (docs/adr/0001-transparencia-de-chaves.md): the
client reads the server's key log, pins the log key, checks that every new
head extends the last one, and compares the keys it is handed with the log."""

import json
import os

import pytest
from test_e2e import Harness, run, until

from crptochat import crypto, kt, ktmonitor
from crptochat.client import ChatError
from crptochat.protocol import b64e
from crptochat.store import Identity, config_dir


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CRPTOCHAT_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(crypto, "SCRYPT_N", 2 ** 10)
    return tmp_path


def alerts(client):
    return [d["text"] for k, d in client.events if k == "kt_alert"]


def impersonate(server, nick):
    """The server hands out a key of its own for ``nick`` (a correctly signed
    session key under a fake identity key): the classic server-side MITM.
    The log, written at registration, still has the real key."""
    fake = crypto.ed_generate()
    dh = crypto.x_pub(crypto.x_generate())
    sess = server.sessions[nick]
    record = {"nick": sess.nick, "ik": b64e(crypto.ed_pub(fake)), "dh": b64e(dh),
              "dh_sig": b64e(crypto.sign(fake, crypto.dh_message(sess.nick, dh)))}
    sess.public = lambda: dict(record)
    return crypto.ed_pub(fake)


async def synced(client):
    await client.kt.sync()
    assert client.kt.usable


def test_the_client_pins_the_log_and_confirms_contacts(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            bob = await h.client("bob")
            # bob registered after alice's first read: the client reads again before deciding
            peer = await alice.resolve("bob")
            await until(lambda: peer.kt == ktmonitor.OK)
            assert peer.trusted and alice.kt.entry_index("bob") == 1
            assert alice.kt.key == h.server.kt_public
            assert alice.kt._first("alice") == (0, alice.identity.ik)
            # the log names nicks only by their VRF index
            assert "alice" not in alice.kt.index and kt.entry_key(alice.kt.names["alice"]) in alice.kt.index
            assert not alerts(alice) and not alerts(bob)
            # what was checked survives the session, per server
            with open(os.path.join(config_dir(), "key_log.json")) as fh:   # noqa: ASYNC230 - a test
                saved = json.load(fh)[alice.store.server_id]
            assert saved["pos"] == 2 and saved["key"] == b64e(h.server.kt_public)
            await alice.send_dm("bob", "oi")
            await until(lambda: any(k == "message" and d["text"] == "oi" for k, d in bob.events))
    run(main())


def test_a_key_the_log_contradicts_is_blocked_until_verified(home):
    async def main():
        async with Harness(home) as h:
            bob = await h.client("bob")
            fake = impersonate(h.server, "bob")
            alice = await h.client("alice")
            await synced(alice)
            peer = await alice.resolve("bob")
            assert peer.ik == fake
            assert peer.kt == ktmonitor.CONFLICT and not peer.trusted
            assert any(k == "kt_conflict" and d["nick"] == "bob" for k, d in alice.events)
            with pytest.raises(ChatError) as exc:
                await alice.send_dm("bob", "segredo")
            assert exc.value.code == "kt_conflict"
            # the loop that rechecks contacts keeps it blocked
            alice._kt_apply(peer)
            assert not peer.trusted
            # out of band, the user decides the presented key is right after all
            await alice.accept_logged_conflict("bob")
            assert peer.trusted and alice.store.is_verified("bob")
            assert bob.online
    run(main())


def test_an_anonymous_session_checks_the_proof_that_comes_with_whois(home):
    async def main():
        async with Harness(home) as h:
            bob = await h.client("bob")
            await h.client("carol")
            ident = Identity("guest", crypto.ed_generate())
            anon = await h.client(crypto.guest_nick(ident.ik), identity=ident, guest=True)
            await synced(anon)
            assert anon.kt.index == {}                          # cannot read the entries
            peer = await anon.resolve("carol")
            assert peer.kt == ktmonitor.OK and peer.trusted
            impersonate(h.server, "bob")
            peer = await anon.resolve("bob")
            assert peer.kt == ktmonitor.CONFLICT and not peer.trusted
            with pytest.raises(ChatError) as exc:
                await anon.send_dm("bob", "oi")
            assert exc.value.code == "kt_conflict"
            assert bob.online

            # a key handed out with no proof at all is not confirmed, and the user is told
            whois = h.server._op_whois
            h.server._op_whois = lambda sess, msg: {k: v for k, v in whois(sess, msg).items() if k != "kt"}
            anon.peers.pop("carol")
            peer = await anon.resolve("carol")
            assert peer.kt == ktmonitor.MISSING and peer.trusted
            assert any("carol não está no log" in d["text"] for k, d in anon.events if k == "system")
    run(main())


def test_a_contact_already_verified_is_not_blocked_but_the_conflict_is_shown(home):
    async def main():
        async with Harness(home) as h:
            await h.client("bob")
            fake = impersonate(h.server, "bob")
            alice = await h.client("alice")
            await synced(alice)
            alice.store.accept_key("bob", fake, verified=True)   # compared out of band earlier
            peer = await alice.resolve("bob")
            assert peer.kt == ktmonitor.CONFLICT and peer.trusted
            assert any("você aceitou a chave de bob" in d["text"] for k, d in alice.events if k == "system")
            assert not any(k == "kt_conflict" for k, _ in alice.events)
    run(main())


def test_a_second_key_for_a_nick_is_evidence(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await h.client("bob")
            await synced(alice)
            # the server publishes another key for bob (to fool someone else) and for alice
            for nick in ("bob", "alice"):
                h.server._kt_publish(h.server._kt_record(nick, crypto.ed_pub(crypto.ed_generate()), 0))
            h.server.db.commit()
            await synced(alice)                  # still a consistent log: the lie is in it, signed
            said = alerts(alice)
            # alice has not looked bob up: the log does not tell her whose nick it is
            assert any("duas chaves para um nick (VRF" in a for a in said)
            assert any("OUTRA chave para o seu nick" in a for a in said)
            assert len(alice.kt.evidence) == 2
            assert alice.kt.status("bob", h.server.sessions["bob"].ik) == ktmonitor.LOOKUP
            peer = await alice.resolve("bob")                                  # the whois brings the VRF proof
            assert peer.kt == ktmonitor.OK and alice.kt.entry_index("bob") == 1   # the first one counts
    run(main())


def test_a_rewritten_or_shrunk_log_is_caught(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await h.client("bob")
            await synced(alice)
            # the operator rewrites history: bob's entry gets another key, and the
            # log grows a little so the size alone does not give it away
            h.server.db.execute("UPDATE kt_log SET entry=? WHERE nick_lower='bob'",
                                (kt.entry("bob", crypto.ed_pub(crypto.ed_generate()), 0),))
            h.server.db.commit()
            h.server._kt_open()
            h.server._kt_publish(h.server._kt_record("carol", crypto.ed_pub(crypto.ed_generate()), 0))
            await alice.kt.sync()
            assert "reescrito" in alice.kt.broken and not alice.kt.usable
            assert alice.kt.evidence[-1]["old"]["size"] == 2
            # once broken, it stays broken (the evidence is kept) and nothing is checked against it
            await alice.kt.sync()
            assert alice.kt.status("bob", b"\0" * 32) == ktmonitor.OFF
    run(main())


def test_a_log_that_shrinks_or_forks_at_the_same_size_is_caught(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await h.client("bob")
            await synced(alice)
            old = dict(h.server.kt_head)
            # same size, other root
            h.server.db.execute("DELETE FROM kt_log WHERE nick_lower='bob'")
            h.server.db.execute("INSERT INTO kt_log (idx, nick_lower, entry) VALUES (1, 'bob', ?)",
                                (kt.entry("bob", crypto.ed_pub(crypto.ed_generate()), 0),))
            h.server._kt_open()
            assert h.server.kt_head["size"] == old["size"] and h.server.kt_head["root"] != old["root"]
            await alice.kt.sync()
            assert "mesmo tamanho" in alice.kt.broken

            dave = await h.client("dave")
            await synced(dave)
            assert dave.kt.head["size"] == 3
            # the last entry disappears from what the server signs
            h.server.kt = kt.Tree()
            for (entry,) in h.server.db.execute("SELECT entry FROM kt_log WHERE idx<2 ORDER BY idx"):
                h.server.kt.append(kt.leaf_hash(bytes(entry)))
            h.server._kt_sign()
            await dave.kt.sync()
            assert "encolheu" in dave.kt.broken
    run(main())


def test_the_log_key_is_pinned(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await synced(alice)
            h.server._kt_key = crypto.ed_generate()          # a new log, signed by another key
            h.server.kt_public = crypto.ed_pub(h.server._kt_key)
            h.server.kt_vrf_announce["sig"] = b64e(kt.sign_vrf_key(h.server._kt_key, h.server.kt_vrf_public))
            h.server._kt_sign()
            await alice.kt.sync()
            assert alice.kt.broken == "a chave do log mudou"
            assert alerts(alice)
            # after confirming with the operator, the user may start over
            await alice.kt.reset()
            await synced(alice)
            assert alice.kt.key == h.server.kt_public
    run(main())


def test_a_bad_signature_on_the_head_is_caught(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await synced(alice)
            head = dict(h.server.kt_head)
            head["sig"] = b64e(bytes(64))
            h.server.kt_head = head
            await alice.kt.sync()
            assert "assinatura" in alice.kt.broken
    run(main())


def test_entries_that_do_not_hash_to_the_head_are_caught(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await h.client("bob")
            # the head is right, the entries handed out are not
            h.server.db.execute("UPDATE kt_log SET entry=? WHERE nick_lower='bob'",
                                (kt.entry("bob", crypto.ed_pub(crypto.ed_generate()), 0),))
            await alice.kt.reset()
            await alice.kt.sync()
            assert "não batem" in alice.kt.broken
    run(main())


def test_a_server_without_the_log_still_works(home):
    async def main():
        async with Harness(home) as h:
            from crptochat import server as srv
            caps = set(srv.CAPS)
            srv.CAPS.discard("kt")
            try:
                alice = await h.client("alice")
                bob = await h.client("bob")
                await until(lambda: any("não tem log de chaves" in d.get("text", "")
                                        for k, d in alice.events if k == "system"))
                peer = await alice.resolve("bob")
                assert peer.trusted and peer.kt == ktmonitor.OFF
                await alice.send_dm("bob", "oi")
                await until(lambda: any(k == "message" and d["text"] == "oi" for k, d in bob.events))
            finally:
                srv.CAPS.clear()
                srv.CAPS.update(caps)
    run(main())


def test_the_interface_shows_what_the_log_says(home):
    from test_tui_features import World, choose, lines, type_line
    from test_tui_features import until as ui_until

    async def main():
        world = World(home)
        app = await world.start()
        await world.peer("bob")
        await world.peer("carol")
        impersonate(world.server, "carol")
        async with app.run_test(size=(140, 40)) as pilot:
            await ui_until(pilot, lambda: app.client.online and app.client.kt.complete)
            await type_line(pilot, "/whois bob")
            await ui_until(pilot, lambda: any("log de chaves: ✓ a chave confere com o log (entrada 0)" in ln
                                              for ln in lines(app)))

            await type_line(pilot, "/whois carol")
            await ui_until(pilot, lambda: any("NÃO confere" in ln and "/verify carol" in ln for ln in lines(app)))
            assert any("ALERTA" in ln and "carol" in ln for ln in lines(app))
            await type_line(pilot, "/verify carol")
            await choose(pilot, app, "yes")
            await ui_until(pilot, lambda: any("desbloqueado" in ln for ln in lines(app)))
            assert app.client.peers["carol"].trusted

            await type_line(pilot, "/log")
            await ui_until(pilot, lambda: any("consistente" in ln for ln in lines(app)))
            assert any(kt.key_fingerprint(world.server.kt_public) in ln for ln in lines(app))
            assert any("3 de 3 entradas" in ln for ln in lines(app))
        await world.stop()
    run(main())


def test_malformed_data_is_handled_not_raised(home):
    """b64d raises ProtocolError (not a ValueError): bad base64 from the server,
    in a proof or in the local file must still be caught."""
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await synced(alice)
            ik = alice.identity.ik
            for proof in ({"entry": "!!", "i": 0, "size": 1, "path": []},
                          {"entry": b64e(kt.entry("alice", ik, 0)), "i": 0, "size": 1, "path": ["!!"]}):
                assert alice.kt.check_proof("alice", ik, proof) == ktmonitor.MISSING

            head = dict(h.server.kt_head)
            head["root"] = "não é base64"
            h.server.kt_head = head
            await alice.kt.sync()
            assert alice.kt.broken == "o servidor mandou uma cabeça do log malformada"

            # a damaged key_log.json: the client starts over instead of failing to start
            path = os.path.join(config_dir(), "key_log.json")
            with open(path) as fh:     # noqa: ASYNC230 - a test
                data = json.load(fh)
            data[alice.store.server_id]["frontier"] = ["!!"]
            with open(path, "w") as fh:     # noqa: ASYNC230 - a test
                json.dump(data, fh)
            fresh = ktmonitor.KeyLog(alice)
            assert fresh.key is None and fresh.pos == 0
    run(main())


def test_malformed_entries_put_the_log_out_of_use(home):
    async def main():
        async with Harness(home) as h:
            alice = await h.client("alice")
            await h.client("bob")
            real = h.server._op_kt_entries

            def bad(sess, msg):
                reply = real(sess, msg)
                reply["entries"] = ["!!" for _ in reply["entries"]]
                return reply
            h.server._op_kt_entries = bad
            await alice.kt.reset()
            await alice.kt.sync()
            assert alice.kt.broken == "entrada malformada no log"
    run(main())
