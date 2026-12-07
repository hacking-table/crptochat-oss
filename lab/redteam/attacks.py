#!/usr/bin/env python3
"""Laboratório de red team do crptochat: o servidor (e a rede) como atacante.

Roda tudo em 127.0.0.1, com servidores, identidades e certificados descartáveis
num diretório temporário. Não fala com nenhum host de fora e recusa rodar se
CRPTOCHAT_HOME apontar para algo que não seja o diretório do lab.

    python3 lab/redteam/attacks.py            # todos os cenários
    python3 lab/redteam/attacks.py s2 s4      # só alguns

Cada cenário imprime o que o atacante tentou, o que se esperava e o que
aconteceu. Os resultados "o ataque funciona" são achados do modelo (TOFU, primeiro
contato), não bugs: ver lab/redteam/README.md.
"""

from __future__ import annotations

import asyncio
import json
import os
import ssl
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

LAB = Path(tempfile.mkdtemp(prefix="crptochat-redteam-"))
os.environ["CRPTOCHAT_HOME"] = str(LAB / "cfg")          # nunca o ~/.config de verdade

from crptochat import crypto, kt  # noqa: E402
from crptochat.client import ChatClient, ChatError  # noqa: E402
from crptochat.protocol import b64d, b64e  # noqa: E402
from crptochat.server import Server, ensure_cert, make_ssl_context  # noqa: E402
from crptochat.store import Identity, Store  # noqa: E402

crypto.SCRYPT_N = 2 ** 10            # identidades descartáveis: scrypt leve para o lab ser rápido
HOST = "127.0.0.1"                   # o lab só escuta e conecta aqui
PW = "senha-da-chave-lab"
RESULTS: list[tuple[str, str, str, str]] = []   # (cenário, ataque, esperado, observado)


def note(scn: str, attack: str, expected: str, observed: str) -> None:
    RESULTS.append((scn, attack, expected, observed))
    print(f"  [{scn}] {attack}\n      esperado:  {expected}\n      observado: {observed}")


async def until(cond, timeout=8.0) -> bool:
    end = asyncio.get_running_loop().time() + timeout
    while not cond():
        if asyncio.get_running_loop().time() > end:
            return False
        await asyncio.sleep(0.02)
    return True


def received(client, buffer=None) -> list[tuple[str, str]]:
    return [(d["nick"], d["text"]) for k, d in client.events
            if k == "message" and not d["mine"] and (buffer is None or d["buffer"] == buffer)]


class Lab:
    """Servidores e clientes de um cenário; tudo é fechado no fim."""

    def __init__(self, name: str):
        self.dir = LAB / name
        self.dir.mkdir(parents=True)
        self.servers: list[Server] = []
        self.clients: list[tuple[ChatClient, asyncio.Task]] = []
        self.closers: list = []

    async def server(self, tag: str, tls: bool = False, spy: list | None = None) -> tuple[Server, int]:
        srv = Server(str(self.dir / f"srv-{tag}"), reg_limit=0)
        if spy is not None:                      # o operador grava tudo o que chega
            dispatch = srv._dispatch

            def logged(sess, msg, _d=dispatch):
                spy.append(json.dumps(msg, ensure_ascii=False))
                return _d(sess, msg)
            srv._dispatch = logged
        ctx = make_ssl_context(*ensure_cert(str(self.dir / f"srv-{tag}"))) if tls else None
        port = await srv.start(HOST, 0, ctx)
        self.servers.append(srv)
        return srv, port

    async def client(self, port: int, nick: str, *, identity: Identity | None = None, tls: bool = False,
                     pin: str | None = None, store_id: str | None = None, guest: bool = False) -> ChatClient:
        ident = identity or Identity.create(nick, PW, key_dir=str(self.dir / f"keys-{nick}-{port}"))
        events: list = []
        client = ChatClient(HOST, port, ident, Store(store_id or f"{self.dir.name}:{port}:{nick}"),
                            lambda k, d: events.append((k, d)), tls=tls, pin=pin, guest=guest,
                            download_dir=str(self.dir / f"dl-{nick}"))
        client.events = events
        task = asyncio.create_task(client.run())
        self.clients.append((client, task))
        await until(lambda: client.online or any(k == "fatal" for k, _ in events))
        return client

    async def close(self):
        for client, task in self.clients:
            try:
                await client.close()
            except Exception:
                pass
            task.cancel()
        for closer in self.closers:
            closer()
        for srv in self.servers:
            await srv.stop()


# ------------------------------------------------------------------ cenários

async def s1_passive_relay():
    """O operador grava tudo o que passa pelo servidor e procura texto em claro."""
    print("\nS1 · servidor honesto, operador curioso (grava todos os frames)")
    lab, wire = Lab("s1"), []
    try:
        _, port = await lab.server("s1", spy=wire)
        alice, bob, carol = [await lab.client(port, n) for n in ("alice", "bob", "carol")]
        for c in (alice, bob, carol):
            await c.join("#lobby")
        await until(lambda: len(alice.channels["#lobby"].members) == 2)
        alice.send_message("#lobby", "SEGREDO-CANAL-ABERTO-1")
        await alice.create("#cofre", "SENHA-DO-CANAL-PRIVADO")
        await bob.join("#cofre", "SENHA-DO-CANAL-PRIVADO")
        await until(lambda: "bob" in alice.channels["#cofre"].recv)
        bob.send_message("#cofre", "SEGREDO-CANAL-PRIVADO-2")
        await alice.send_dm("carol", "SEGREDO-DM-3")
        await until(lambda: len(received(carol)) >= 2 and received(alice, "#cofre"))
        secrets = ["SEGREDO-CANAL-ABERTO-1", "SENHA-DO-CANAL-PRIVADO", "SEGREDO-CANAL-PRIVADO-2", "SEGREDO-DM-3", PW]
        leaked = [s for s in secrets if any(s in f for f in wire)]
        note("S1", f"procurar {len(secrets)} segredos em {len(wire)} frames gravados",
             "nenhum texto, senha de canal ou senha de chave no servidor",
             "VAZOU: " + ", ".join(leaked) if leaked else "nenhum segredo nos frames (só blobs cifrados)")
        kinds = sorted({json.loads(f).get("t") for f in wire})
        directs = [json.loads(f) for f in wire if json.loads(f).get("t") == "direct"]
        note("S1", "o que o operador consegue tirar dos frames (metadados)",
             "quem, para quem, quando, tipo de frame, faixa de tamanho",
             f"tipos {kinds}; diretas visíveis como 'alice → {directs[0]['to']}' com "
             f"{len(b64d(directs[0]['body']))} bytes (tamanho em faixa, não exato)" if directs else f"tipos {kinds}")
    finally:
        await lab.close()


async def s2_first_contact_mitm():
    """Servidor malicioso no meio desde o primeiro contato (ninguém fez /verify)."""
    print("\nS2 · servidor malicioso, MITM no primeiro contato (sem /verify)")
    lab = Lab("s2")
    stolen: list[str] = []
    try:
        # O operador separa os dois usuários e põe um "sósia" de cada um do outro lado.
        # Numa implantação real é um processo só; aqui são duas portas do mesmo atacante.
        _, port_a = await lab.server("lado-alice")
        _, port_b = await lab.server("lado-bob")
        alice = await lab.client(port_a, "alice")
        bob = await lab.client(port_b, "bob")
        fake_bob = await lab.client(port_a, "bob", identity=Identity.create("bob", "x", key_dir=str(lab.dir / "mallory-bob")))
        fake_alice = await lab.client(port_b, "alice", identity=Identity.create("alice", "x", key_dir=str(lab.dir / "mallory-alice")))

        async def relay(shadow: ChatClient, peer: str, forward: ChatClient, to: str):
            """O sósia decifra (a chave é do atacante), guarda e repassa com a outra chave falsa."""
            seen = 0
            while True:
                msgs = received(shadow, "@" + peer)
                for _, text in msgs[seen:]:
                    stolen.append(text)
                    await forward.send_dm(to, text)
                seen = len(msgs)
                await asyncio.sleep(0.02)
        for args in ((fake_bob, "alice", fake_alice, "bob"), (fake_alice, "bob", fake_bob, "alice")):
            lab.closers.append(asyncio.create_task(relay(*args)).cancel)

        await alice.send_dm("bob", "oi bob, aqui é a alice: SEGREDO-MITM-1")
        ok1 = await until(lambda: received(bob, "@alice"))
        await bob.send_dm("alice", "oi alice: SEGREDO-MITM-2")
        ok2 = await until(lambda: received(alice, "@bob"))
        note("S2", "trocar as chaves de bob e alice no primeiro contato e repassar as mensagens",
             "limite do TOFU: funciona sem conferência fora de banda (a conversa abre com o aviso de não conferido)",
             f"atacante leu {stolen!r}; bob recebeu={ok1}, alice recebeu={ok2}, "
             f"nenhum aviso de chave: {not any(k == 'key_changed' for k, _ in alice.events + bob.events)}")

        sn_alice = crypto.safety_number(alice.identity.ik, alice.peers["bob"].ik)
        sn_bob = crypto.safety_number(bob.identity.ik, bob.peers["alice"].ik)
        note("S2", "alice e bob comparam o número de segurança (/whois + /verify) por outro canal",
             "os números diferem: o MITM aparece",
             "DIFEREM, MITM detectado" if sn_alice != sn_bob else "IGUAIS (o MITM passaria despercebido)")
    finally:
        await lab.close()


async def s3_key_swap_after_contact():
    """O servidor troca a chave de bob depois que alice já falou com ele."""
    print("\nS3 · servidor troca a chave depois do primeiro contato")
    lab = Lab("s3")
    try:
        srv, port = await lab.server("s3")
        alice, bob = await lab.client(port, "alice"), await lab.client(port, "bob")
        await alice.send_dm("bob", "primeiro contato")
        await until(lambda: received(bob, "@alice"))
        mallory, mallory_dh = crypto.ed_generate(), crypto.x_generate()
        sess = srv.sessions["bob"]
        sess.ik = crypto.ed_pub(mallory)
        sess.dh = crypto.x_pub(mallory_dh)
        sess.dh_sig = crypto.sign(mallory, crypto.dh_message("bob", sess.dh))
        try:
            await alice.resolve("bob")
            await alice.send_dm("bob", "SEGREDO-DEPOIS-DA-TROCA")
            outcome = "ENVIOU para a chave do atacante"
        except ChatError as exc:
            outcome = f"recusado ({exc.code}); evento key_changed: {any(k == 'key_changed' for k, _ in alice.events)}"
        note("S3", "apresentar outra chave (assinada pelo atacante) para bob",
             "recusado: a chave fixada vence e as mensagens ficam bloqueadas até /verify", outcome)
    finally:
        await lab.close()


async def s4_tls_mitm():
    """Proxy TLS na rede, com certificado próprio, entre o cliente e o servidor."""
    print("\nS4 · MITM de rede no TLS (proxy com outro certificado)")
    lab, seen = Lab("s4"), []
    try:
        _, real_port = await lab.server("s4", tls=True)
        probe = await lab.client(real_port, "probe", tls=True, store_id="s4-probe")
        real_pin = probe.store.server_pin()

        proxy_dir = lab.dir / "proxy"
        proxy_dir.mkdir()
        proxy_ctx = make_ssl_context(*ensure_cert(str(proxy_dir)))
        upstream_ctx = ssl.create_default_context()
        upstream_ctx.check_hostname = False
        upstream_ctx.verify_mode = ssl.CERT_NONE

        async def handle(r, w):
            ur, uw = await asyncio.open_connection(HOST, real_port, ssl=upstream_ctx)

            async def pipe(src, dst, log):
                try:
                    while line := await src.readline():
                        if log:
                            seen.append(line.decode(errors="replace"))
                        dst.write(line)
                        await dst.drain()
                finally:
                    dst.close()
            await asyncio.gather(pipe(r, uw, True), pipe(ur, w, False), return_exceptions=True)
        proxy = await asyncio.start_server(handle, HOST, 0, ssl=proxy_ctx)
        lab.closers.append(proxy.close)
        proxy_port = proxy.sockets[0].getsockname()[1]

        pinned = await lab.client(proxy_port, "alice", tls=True, pin=real_pin, store_id="s4-alice")
        fatal = [d.get("code") for k, d in pinned.events if k == "fatal"]
        note("S4", "cliente com --pin (o do site) atravessa o proxy",
             "recusa conectar (pin)", f"online={pinned.online}, erro={fatal or 'nenhum'}")

        naive = await lab.client(proxy_port, "bob", tls=True, store_id="s4-bob")
        await naive.join("#lobby")
        naive.send_message("#lobby", "SEGREDO-ATRAS-DO-PROXY")
        await asyncio.sleep(0.3)
        leaked = any("SEGREDO-ATRAS-DO-PROXY" in f for f in seen)
        note("S4", "cliente SEM --pin, primeira conexão, atravessa o proxy",
             "conecta (TOFU fixa o certificado do proxy), mas o proxy só vê o que o servidor veria",
             f"online={naive.online}, pin gravado = do proxy: {naive.store.server_pin() != real_pin}, "
             f"texto em claro no proxy: {leaked} ({len(seen)} frames lidos)")
    finally:
        await lab.close()


async def s5_tamper_and_replay():
    """O servidor altera ou reenvia uma mensagem direta."""
    print("\nS5 · servidor adultera e reenvia mensagens diretas")
    lab = Lab("s5")
    try:
        srv, port = await lab.server("s5")
        alice, bob = await lab.client(port, "alice"), await lab.client(port, "bob")
        await alice.send_dm("bob", "aquecimento")
        await until(lambda: received(bob, "@alice"))
        mode = {"m": None}
        captured: list[dict] = []
        original = srv._op_direct

        def evil(sess, msg):
            if sess.nick == "alice" and mode["m"] == "tamper":
                body = bytearray(b64d(msg["body"]))
                body[len(body) // 2] ^= 0x01
                msg = {**msg, "body": b64e(bytes(body))}
            if sess.nick == "alice" and mode["m"] == "replay":
                captured.append(msg)
            return original(sess, msg)
        srv._op_direct = evil

        mode["m"] = "tamper"
        before = len(received(bob, "@alice"))
        await alice.send_dm("bob", "SEGREDO-ADULTERADO")
        await asyncio.sleep(0.4)
        got = received(bob, "@alice")[before:]
        note("S5", "trocar um bit do envelope no caminho", "bob descarta (autenticação falha)",
             f"bob recebeu {got!r}" if got else "descartado, nada exibido")

        async def replay(text: str) -> str:
            mode["m"] = "replay"
            await alice.send_dm("bob", text)
            await until(lambda: received(bob, "@alice")[-1:] == [("alice", text)])
            mode["m"] = None
            body = b64d(captured[-1]["body"])
            fmt = {28: "v1", 21: "v2", 57: "v3 (Double Ratchet)"}.get(len(body) % 64, "?")
            srv.sessions["bob"].send({"t": "direct", "from": "alice", "body": captured[-1]["body"]})
            await asyncio.sleep(0.4)
            return f"envelope {fmt}: exibida {sum(t == text for _, t in received(bob, '@alice'))}x"

        # bob ainda não respondeu: alice não sabe se ele tem cliente novo e manda v1
        note("S5", "reenviar um envelope antes de bob responder (conversa de mão única)",
             "bob mostra uma vez só", await replay("SEGREDO-REENVIADO-1"))
        await bob.send_dm("alice", "respondi")
        await until(lambda: received(alice, "@bob"))
        await asyncio.sleep(0.2)
        note("S5", "reenviar um envelope depois de bob responder",
             "bob mostra uma vez só", await replay("SEGREDO-REENVIADO-2"))
    finally:
        await lab.close()


async def s6_pq_downgrade():
    """O servidor tira a prekey pós-quântica de bob antes do primeiro recado offline."""
    print("\nS6 · downgrade do pós-quântico (ML-KEM) no recado offline")
    lab = Lab("s6")
    try:
        srv, port = await lab.server("s6")
        bob = await lab.client(port, "bob")
        from crptochat import mailbox
        await until(lambda: srv.db.execute("SELECT COUNT(*) FROM onetime_keys WHERE nick_lower='bob'").fetchone()[0]
                    == mailbox.OPK_TARGET and not bob.mail.busy)
        # alice ainda não falou com bob: primeiro contato
        srv.db.execute("UPDATE prekeys SET kem=NULL, kem_sig=NULL WHERE nick_lower='bob'")
        srv.db.commit()
        alice = await lab.client(port, "alice")
        await bob.close()
        await until(lambda: "bob" not in srv.sessions)
        try:
            await alice.send_dm("bob", "SEGREDO-OFFLINE")
            row = srv.db.execute("SELECT body FROM mailbox WHERE to_lower='bob'").fetchone()
            pq = bytes(row[0])[0] == crypto.MAIL_PQ
            out = f"enviou {'COM' if pq else 'SEM'} ML-KEM (só X25519)"
        except ChatError as exc:
            out = f"recusado ({exc.code})"
        warned = any(k == "system" and "sem a camada pós-quântica" in d.get("text", "") for k, d in alice.events)
        note("S6", "remover a prekey ML-KEM antes do primeiro recado offline",
             "limite do primeiro contato: sai só com X25519, e alice é avisada; depois de ver a "
             "ML-KEM uma vez, recusa (tests/test_pq.py)", f"{out}; aviso para alice: {warned}")
    finally:
        await lab.close()


async def s7_channel_replay():
    """O servidor reenvia uma mensagem de canal (aberto e privado)."""
    print("\nS7 · servidor reenvia mensagens de canal")
    for private in (False, True):
        lab, wire = Lab(f"s7-{'priv' if private else 'pub'}"), []
        try:
            srv, port = await lab.server("s7", spy=wire)
            alice, bob = await lab.client(port, "alice"), await lab.client(port, "bob")
            chan = "#cofre" if private else "#lobby"
            if private:
                await alice.create(chan, "senha-do-lab")
                await bob.join(chan, "senha-do-lab")
                await until(lambda: "bob" in alice.channels[chan].recv)
            else:
                await alice.join(chan)
                await bob.join(chan)
                await until(lambda: len(alice.channels[chan].members) == 1)
            await asyncio.sleep(0.2)
            alice.send_message(chan, "SEGREDO-DO-CANAL")
            await until(lambda: received(bob, chan))
            frame = [json.loads(f) for f in wire if json.loads(f).get("t") == "msg"][-1]
            srv.sessions["bob"].send({"t": "msg", "chan": chan, "from": "alice", "body": frame["body"]})
            await asyncio.sleep(0.4)
            n = [t for _, t in received(bob, chan)].count("SEGREDO-DO-CANAL")
            note("S7", f"reenviar uma mensagem em canal {'privado' if private else 'aberto'}",
                 "bob mostra uma vez só", f"exibida {n}x")
        finally:
            await lab.close()


def _impersonate(srv: Server, nick: str) -> bytes:
    """O servidor passa a entregar, para todo mundo, uma chave dele no lugar da de ``nick``
    (com a chave de sessão assinada corretamente). O log continua com a verdadeira."""
    mallory, dh = crypto.ed_generate(), crypto.x_pub(crypto.x_generate())
    sess = srv.sessions[nick]
    record = {"nick": sess.nick, "ik": b64e(crypto.ed_pub(mallory)), "dh": b64e(dh),
              "dh_sig": b64e(crypto.sign(mallory, crypto.dh_message(sess.nick, dh)))}
    sess.public = lambda: dict(record)
    return crypto.ed_pub(mallory)


async def s2b_first_contact_mitm_with_log():
    """O mesmo MITM do S2, num servidor só, agora com o log de chaves."""
    print("\nS2b · MITM no primeiro contato, num servidor com log de chaves")
    lab = Lab("s2b")
    try:
        srv, port = await lab.server("s2b")
        await lab.client(port, "bob")
        _impersonate(srv, "bob")                      # a chave de bob registrada no log é a verdadeira
        alice = await lab.client(port, "alice")
        await alice.kt.sync()
        await alice.resolve("bob")
        try:
            await alice.send_dm("bob", "SEGREDO-PRIMEIRO-CONTATO")
            outcome = "ENVIOU para a chave do atacante"
        except ChatError as exc:
            outcome = f"recusado ({exc.code}); alerta kt_conflict: {any(k == 'kt_conflict' for k, _ in alice.events)}"
        note("S2b", "entregar a alice uma chave falsa de bob, que não é a do log",
             "recusado: a chave contradiz o log; mensagens bloqueadas até /verify", outcome)

        # Para enganar de forma verificável, o servidor tem de pôr a chave falsa no log.
        # Aí o próprio bob vê uma segunda entrada para o nick dele.
        bob = lab.clients[0][0]
        srv._kt_publish(srv._kt_record("bob", crypto.ed_pub(crypto.ed_generate()), 0))
        srv.db.commit()
        await bob.kt.sync()
        seen = [d["text"] for k, d in bob.events if k == "kt_alert"]
        note("S2b", "publicar a chave falsa no log para ela passar na conferência",
             "bob vê outra entrada para o nick dele e recebe o alerta, com evidência guardada",
             f"alertas de bob: {seen!r}")
    finally:
        await lab.close()


async def s8_rewritten_log():
    """O operador reescreve o log (troca uma entrada antiga) e continua assinando."""
    print("\nS8 · log de chaves reescrito")
    lab = Lab("s8")
    try:
        srv, port = await lab.server("s8")
        alice = await lab.client(port, "alice")
        await lab.client(port, "bob")
        await alice.kt.sync()
        srv.db.execute("UPDATE kt_log SET entry=? WHERE nick_lower='bob'",
                       (kt.entry("bob", crypto.ed_pub(crypto.ed_generate()), 0),))
        srv.db.commit()
        srv._kt_open()                                # recalcula e assina a raiz do log adulterado
        await lab.client(port, "carol")               # e o log cresce, para o tamanho não denunciar
        await alice.kt.sync()
        note("S8", "trocar a chave de bob numa entrada já publicada e assinar o log novo",
             "alice recusa a cabeça nova (sem prova de consistência) e guarda as duas cabeças",
             f"log fora de uso: {alice.kt.broken!r}; evidências guardadas: {len(alice.kt.evidence)}")
    finally:
        await lab.close()


async def s10_key_without_proof():
    """O servidor entrega uma chave sem a prova de inclusão no log."""
    print("\nS10 · chave entregue sem prova do log")
    lab = Lab("s10")
    try:
        srv, port = await lab.server("s10")
        await lab.client(port, "bob")
        whois = srv._op_whois
        srv._op_whois = lambda sess, msg: {k: v for k, v in whois(sess, msg).items() if k != "kt"}
        ident = Identity("guest", crypto.ed_generate())
        anon = await lab.client(port, crypto.guest_nick(ident.ik), identity=ident, store_id="s10-anon", guest=True)
        await anon.kt.sync()
        peer = await anon.resolve("bob")
        warned = any("não está no log" in d["text"] for k, d in anon.events if k == "system")
        note("S10", "responder ao whois de uma sessão anônima sem o campo kt",
             "a chave fica como não confirmada pelo log e o cliente avisa",
             f"estado no log: {peer.kt}; aviso mostrado: {warned}")
    finally:
        await lab.close()


def _split_view(srv: Server, victims: set[str], nick: str, fake: bytes) -> None:
    """O servidor mostra às vítimas um log próprio, assinado pela chave do log, em que
    ``nick`` tem a chave do atacante; os outros veem o verdadeiro. As cossinaturas das
    testemunhas vão junto, sem mudança (o servidor não consegue forjá-las)."""
    real_head, real_cons, real_entries = srv._op_kt_head, srv._op_kt_consistency, srv._op_kt_entries

    def forked():
        rows = [bytes(r[0]) for r in srv.db.execute("SELECT entry FROM kt_log ORDER BY idx")]
        real_entry = bytes(srv.db.execute("SELECT entry FROM kt_log WHERE nick_lower=? ORDER BY idx",
                                          (nick.lower(),)).fetchone()[0])
        name = kt.parse_entry(real_entry)[0]      # o nick (kt1) ou o índice VRF dele (kt2), mantido
        forged = kt.entry_v2(name, fake, 0) if isinstance(name, bytes) else kt.entry(name, fake, 0)
        rows = [forged if e == real_entry else e for e in rows]
        tree = kt.Tree()
        for e in rows:
            tree.append(kt.leaf_hash(e))
        return rows, tree

    def victim(sess):
        return (sess.nick or "").lower() in victims

    def head(sess, msg):
        if not victim(sess):
            return real_head(sess, msg)
        _, tree = forked()
        size, root, ts = len(tree), tree.root(), int(time.time() * 1000)
        return {"key": b64e(srv.kt_public), "cosigs": srv._kt_cosigs(), "vrf": srv.kt_vrf_announce,
                "head": {"size": size, "root": b64e(root), "ts": ts,
                         "sig": b64e(kt.sign_head(srv._kt_key, size, root, ts))}}

    def consistency(sess, msg):
        if not victim(sess):
            return real_cons(sess, msg)
        return {"path": [b64e(p) for p in forked()[1].consistency_proof(msg["old"], msg["new"])]}

    def entries(sess, msg):
        if not victim(sess):
            return real_entries(sess, msg)
        rows = forked()[0]
        return {"start": msg["start"], "size": len(rows), "entries": [b64e(e) for e in rows[msg["start"]:]]}
    srv._op_kt_head, srv._op_kt_consistency, srv._op_kt_entries = head, consistency, entries


async def s11_split_view_with_witness():
    """A mesma visão dividida do S9, mas alice confia numa testemunha: não precisa de terceiro."""
    print("\nS11 · visão dividida contra quem confia numa testemunha")
    lab = Lab("s11")
    try:
        witness = crypto.ed_generate()
        srv, port = await lab.server("s11")
        srv.kt_witnesses = {crypto.ed_pub(witness)}
        await lab.client(port, "bob")
        observer = await lab.client(port, "testemunha")
        await observer.kt.sync()
        head = observer.kt.head                         # a testemunha confere e cossina o log verdadeiro
        ts = int(time.time() * 1000)
        await observer.request({"t": "kt_cosign", "witness": b64e(crypto.ed_pub(witness)), "size": head["size"],
                                "root": b64e(head["root"]), "ts": ts,
                                "sig": b64e(kt.cosign(witness, observer.kt.key, head["size"], head["root"], ts))})
        _split_view(srv, {"alice"}, "bob", crypto.ed_pub(crypto.ed_generate()))
        alice = await lab.client(port, "alice")
        alice.kt.add_witness(crypto.ed_pub(witness))
        await alice.kt.sync()
        note("S11", "mostrar a alice, que confia numa testemunha, um log que a testemunha não viu",
             "alice recusa na hora: a cabeça dela não é continuação da cossinada, sem esperar mensagem de ninguém",
             f"log fora de uso: {alice.kt.broken!r}")
    finally:
        await lab.close()


async def s9_split_view():
    """O servidor mostra a alice um log em que a chave de bob é a do atacante, e o
    verdadeiro para os outros. A própria alice não tem como ver a mentira sozinha."""
    print("\nS9 · visão dividida do log de chaves")
    lab = Lab("s9")
    try:
        srv, port = await lab.server("s9")
        await lab.client(port, "bob")
        carol = await lab.client(port, "carol")
        fake = crypto.ed_pub(crypto.ed_generate())
        _split_view(srv, {"alice"}, "bob", fake)

        alice = await lab.client(port, "alice")
        await alice.kt.sync()
        alice.kt.learn_from("bob", (await alice.request({"t": "kt_proof", "nick": "bob"}))["kt"])
        first = alice.kt._first("bob")
        before = alice.kt.usable and first is not None and first[1] == fake
        note("S9", "mostrar a alice um log próprio, assinado pela chave do log, com a chave falsa de bob",
             "sozinha, alice não percebe (o log dela é coerente)",
             f"log de alice coerente e com a chave falsa de bob: {before}")
        await carol.kt.sync()
        await carol.send_dm("alice", "oi alice")          # a mensagem leva, cifrada, a cabeça que carol viu
        caught = await until(lambda: alice.kt.broken is not None)
        note("S9", "carol (que vê o log verdadeiro) manda uma mensagem qualquer para alice",
             "alice compara as cabeças e acusa a visão dividida, com as duas cabeças assinadas como prova",
             f"detectado={caught}: {alice.kt.broken!r}")
    finally:
        await lab.close()


async def s12_enumerate_nicks():
    """Uma conta registrada lê o log inteiro (é para isso que ele existe) e tenta
    tirar dele a lista de usuários do servidor."""
    print("\nS12 · enumerar os nicks pelo log de chaves")
    lab = Lab("s12")
    try:
        _srv, port = await lab.server("s12")
        nicks = ["alice", "bob", "carol", "dave"]
        for nick in nicks:
            await lab.client(port, nick)
        mallory = await lab.client(port, "mallory")
        reply = await mallory.request({"t": "kt_entries", "start": 0})
        raw = [b64d(e) for e in reply["entries"]]
        named = sum(any(n.encode() in e.lower() for n in nicks) for e in raw)
        note("S12", "ler todas as entradas do log e procurar nicks nelas",
             "nenhum nick aparece: cada entrada traz só o índice VRF do nick e a chave",
             f"{len(raw)} entradas, {named} com nick legível")
        # sem a chave secreta do VRF, o índice de um palpite não sai do log: só pedindo ao servidor
        guesses = ["alice", "zoe", "root", "admin"]
        found = []
        for guess in guesses:
            try:
                await mallory.request({"t": "kt_proof", "nick": guess})
                found.append(guess)
            except ChatError:
                pass
        note("S12", f"testar palpites ({', '.join(guesses)}) com kt_proof",
             "cada palpite é uma consulta ao servidor, sujeita ao limite de taxa, como o whois",
             f"confirmados: {found} (o mesmo que o whois já diria, um por consulta)")
    finally:
        await lab.close()


SCENARIOS = {"s1": s1_passive_relay, "s2": s2_first_contact_mitm, "s3": s3_key_swap_after_contact,
             "s4": s4_tls_mitm, "s5": s5_tamper_and_replay, "s6": s6_pq_downgrade, "s7": s7_channel_replay,
             "s2b": s2b_first_contact_mitm_with_log, "s8": s8_rewritten_log, "s9": s9_split_view,
             "s10": s10_key_without_proof, "s11": s11_split_view_with_witness,
             "s12": s12_enumerate_nicks}


async def main(names):
    print(f"laboratório em {LAB} (só {HOST}, tudo descartável)")
    for name in names:
        try:
            await SCENARIOS[name]()
        except Exception as exc:          # um cenário quebrado não esconde os outros
            note(name.upper(), "cenário", "rodar até o fim", f"ERRO NO LAB: {type(exc).__name__}: {exc}")
    print("\nresumo")
    for scn, attack, _, observed in RESULTS:
        print(f"  {scn}  {attack}\n       → {observed}")


if __name__ == "__main__":
    picked = [a.lower() for a in sys.argv[1:]] or list(SCENARIOS)
    unknown = [p for p in picked if p not in SCENARIOS]
    if unknown:
        sys.exit(f"cenário desconhecido: {', '.join(unknown)} (use {', '.join(SCENARIOS)})")
    asyncio.run(main(picked))
