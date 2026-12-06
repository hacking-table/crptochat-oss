"""Auditor of a server's key log (docs/adr/0001-transparencia-de-chaves.md, phase 3).

    python -m crptochat.kt audit HOST[:PORTA] [--heads cabecas.jsonl]
                                 [--compare outras.jsonl ...] [--every SEGUNDOS]
                                 [--nick CONTA] [--pin FP] [--no-tls]

Anyone can run it. It does what the client does in the background, but on its
own and with a record anyone can read:

- pins the log key on first contact and checks every signed head: valid
  signature, and a pure extension of the previous one (consistency proof);
- with ``--nick`` (a registered account used only for this: its offline
  messages are fetched like in any client) it also reads every entry and
  checks that they hash to the signed root, and flags a nick with two keys;
- ``--heads FILE`` appends each new head to a JSON Lines file, to publish
  (a static page, a git repository): it is what other people compare against;
- ``--compare FILE`` checks heads that someone else published (another
  auditor, a friend on another network) against what this server shows here.
  Two heads signed by the same log key that are not one the continuation of
  the other are proof of a split view.

Exit status: 0 when everything checked out, 2 when the log proved bad (the
evidence is printed and kept in key_log.json), 1 when it could not check.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
import tempfile
import time

from . import crypto, kt
from .protocol import DEFAULT_PORT, b64e, valid_nick


def parse_server(value: str) -> tuple[str, int]:
    host, sep, port = value.rpartition(":")
    if sep and port.isdigit() and ":" not in host:
        return host, int(port)
    return value, DEFAULT_PORT


def read_heads(path: str) -> list[tuple[str, dict]]:
    """The heads of a published file, one JSON object per line; bad lines are skipped."""
    out = []
    with open(path, encoding="utf-8") as fh:
        for number, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if isinstance(data, dict):
                out.append((f"{os.path.basename(path)}:{number}", data))
    return out


class Auditor:
    def __init__(self, args):
        self.args = args
        self.host, self.port = parse_server(args.server)
        self.alerts: list[str] = []
        self.fatal: str | None = None
        self.last_written: tuple[int, bytes] | None = None

    def say(self, text: str) -> None:
        print(text, flush=True)

    def on_event(self, kind: str, data: dict) -> None:
        if kind == "kt_alert":
            self.alerts.append(data["text"])
        elif kind == "system" and data.get("level") in ("err", "warn"):
            self.say(f"  {data['level']}: {data['text']}")
        elif kind == "fatal":
            self.fatal = data.get("text") or data.get("code") or "conexão recusada"

    def identity(self):
        from .store import Identity
        if not self.args.nick:
            return Identity("guest", crypto.ed_generate()), True
        if not valid_nick(self.args.nick):
            raise SystemExit("nick inválido")
        secret = os.environ.get("CRPTOCHAT_PASSPHRASE")
        if secret is None:
            secret = getpass.getpass(f"senha da identidade '{self.args.nick}': ")
        return Identity.load(self.args.nick, secret, self.args.key_dir), False

    def publish(self, log) -> None:
        if not self.args.heads or log.head is None:
            return
        head = log.head
        mark = (head["size"], head["root"])
        if mark == self.last_written:
            return
        self.last_written = mark
        # the same fields a client gossips, so a published file is checked the same way
        line = {"server": f"{self.host}:{self.port}", "key": b64e(log.key), **log._dump_head(head),
                "seen": int(time.time())}
        with open(self.args.heads, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, separators=(",", ":")) + "\n")

    async def round(self, client) -> None:
        log = client.kt
        await log.sync()
        if not log.available:
            raise RuntimeError("este servidor não tem log de chaves (transparência)")
        for path in self.args.compare:
            for who, data in read_heads(path):
                if log.broken:
                    break
                await log.compare(data, who)
        self.publish(log)
        head = log.head
        if log.broken:
            return
        read = "anônimo: só cabeças e consistência" if client.guest else f"{log.pos} entradas conferidas"
        self.say(f"ok  {time.strftime('%Y-%m-%d %H:%M:%S')}  log com {head['size'] if head else 0} registro(s)"
                 f" · {read} · chave do log {kt.key_fingerprint(log.key)}")

    async def run(self) -> int:
        from .client import ChatClient
        from .store import Store
        identity, guest = self.identity()
        store = Store(f"audit:{self.host}:{self.port}")
        client = ChatClient(self.host, self.port, identity, store, self.on_event, tls=not self.args.no_tls,
                            pin=self.args.pin, guest=guest,
                            download_dir=os.path.join(tempfile.gettempdir(), "crptochat-audit-unused"))
        task = asyncio.create_task(client.run())
        try:
            deadline = asyncio.get_running_loop().time() + self.args.timeout
            while not client.online and self.fatal is None:
                if asyncio.get_running_loop().time() > deadline or task.done():
                    self.say(f"erro: não conectou em {self.host}:{self.port}")
                    return 1
                await asyncio.sleep(0.05)
            if self.fatal:
                self.say(f"erro: {self.fatal}")
                return 1
            while True:
                try:
                    await self.round(client)
                except Exception as exc:      # noqa: BLE001 - report and keep the exit status meaningful
                    self.say(f"erro: {exc}")
                    return 1
                for text in self.alerts:
                    self.say(f"ALERTA: {text}")
                self.alerts.clear()
                if client.kt.broken:
                    self.say(f"LOG FORA DE USO: {client.kt.broken}")
                    self.say("evidência: " + json.dumps(client.kt.evidence[-1:], ensure_ascii=False))
                    return 2
                if not self.args.every:
                    return 0
                await asyncio.sleep(self.args.every)
        finally:
            await client.close()
            task.cancel()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m crptochat.kt",
                                 description="Ferramentas do log de chaves (transparência).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="acompanha e confere o log de chaves de um servidor")
    a.add_argument("server", help=f"host[:porta] do servidor (porta padrão {DEFAULT_PORT})")
    a.add_argument("--heads", help="arquivo JSON Lines onde cada cabeça nova é acrescentada (para publicar)")
    a.add_argument("--compare", action="append", default=[], metavar="ARQUIVO",
                   help="cabeças publicadas por outra pessoa ou auditor (JSON Lines); pode repetir")
    a.add_argument("--every", type=int, default=0, metavar="SEGUNDOS",
                   help="repete a cada N segundos (padrão: uma rodada só)")
    a.add_argument("--nick", help="conta registrada, só do auditor, para ler todas as entradas "
                                  "(senha em CRPTOCHAT_PASSPHRASE ou perguntada)")
    a.add_argument("--key-dir", help="pasta da chave da conta (padrão: a do crptochat)")
    a.add_argument("--pin", help="fingerprint do certificado TLS do servidor")
    a.add_argument("--no-tls", action="store_true", help="sem TLS (só para teste local)")
    a.add_argument("--timeout", type=float, default=30, metavar="SEGUNDOS",
                   help="quanto esperar pela conexão (padrão: 30)")
    args = ap.parse_args(argv)
    if args.every < 0:
        ap.error("--every precisa ser 0 ou mais")
    for path in args.compare:
        if not os.path.isfile(path):
            ap.error(f"arquivo não encontrado: {path}")
    return asyncio.run(Auditor(args).run())


if __name__ == "__main__":
    sys.exit(main())
