"""The client side of key transparency (docs/adr/0001-transparencia-de-chaves.md).

What this machine checks of the server's public log of nick -> key bindings:

- the log key is pinned on first sight, like the TLS certificate;
- every new signed head must be a pure extension of the last one seen here
  (consistency proof), so the log cannot be rewritten behind our back;
- registered clients read every entry, in order, and check that they hash to
  the signed root. That gives a local index ``nick -> first key`` that the
  server cannot lie about without leaving two signed, contradictory heads;
- a second entry for a nick already in the log is evidence of misbehavior,
  and a second entry for *our own* nick means someone may be impersonating us.

Anonymous clients cannot read the entries; they check the inclusion proof
that comes with ``whois`` against the signed head instead.

What it does not catch yet: a server that shows different logs to different
people (split view). Comparing heads with other people is phase 3.
"""

from __future__ import annotations

import asyncio
import time

from . import kt
from .protocol import ProtocolError, b64d, b64e

# What a binding looks like to the client, as seen from the log.
OK = "ok"                 # the log has this key as the (first) key of the nick
CONFLICT = "conflict"     # the log has another key for the nick
MISSING = "missing"       # the log does not have the nick at all
UNCHECKED = "unchecked"   # not known yet (anonymous session without proof, log not read)
OFF = "off"               # this server has no log, or the log already proved bad

# what bad data from the server, a peer or a damaged file raises (b64d raises ProtocolError)
MALFORMED = (KeyError, TypeError, ValueError, ProtocolError)

MAX_EVIDENCE = 20
SYNC_INTERVAL = 600       # seconds between two reads of the log while connected


class KeyLog:
    def __init__(self, client):
        self.client = client
        self.available = False           # the server announced the log and answered
        self._lock = asyncio.Lock()
        self._said: set[str] = set()      # alerts about our own nick already shown in this run
        self._load()

    # ------------------------------------------------------------ state

    def _load(self) -> None:
        s = self.client.store.kt_state()
        try:
            self.key = b64d(s["key"], 32) if s.get("key") else None
            head = s.get("head")
            self.head = self._parse_head(head) if head else None
            self.pos = int(s.get("pos", 0))
            self.frontier = [b64d(h, 32) for h in s.get("frontier", [])]
            self.index = {str(n): (int(v[0]), b64d(v[1], 32)) for n, v in dict(s.get("index", {})).items()}
            self.broken = s.get("broken")
            self.evidence = list(s.get("evidence", []))[-MAX_EVIDENCE:]
        except MALFORMED:
            # a damaged local file: start over (the server is checked again from scratch)
            self.key, self.head, self.pos, self.frontier, self.index = None, None, 0, [], {}
            self.broken, self.evidence = None, []

    def _save(self) -> None:
        self.client.store.save_kt_state({
            "key": b64e(self.key) if self.key else None,
            "head": self._dump_head(self.head) if self.head else None,
            "pos": self.pos,
            "frontier": [b64e(h) for h in self.frontier],
            "index": {n: [i, b64e(ik)] for n, (i, ik) in self.index.items()},
            "broken": self.broken,
            "evidence": self.evidence[-MAX_EVIDENCE:],
        })

    def reset(self) -> None:
        """Forget everything about this server's log (after a legitimate reset
        of the server, confirmed with its operator)."""
        self.client.store.save_kt_state(None)
        self._load()

    @staticmethod
    def _parse_head(head: dict) -> dict:
        size, ts = head["size"], head["ts"]
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError("tamanho inválido")
        if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
            raise ValueError("hora inválida")
        return {"size": size, "root": b64d(head["root"], 32), "ts": ts, "sig": b64d(head["sig"], 64)}

    @staticmethod
    def _dump_head(head: dict) -> dict:
        return {"size": head["size"], "root": b64e(head["root"]), "ts": head["ts"], "sig": b64e(head["sig"])}

    @property
    def usable(self) -> bool:
        return self.available and not self.broken

    @property
    def complete(self) -> bool:
        """The local index covers the whole of the last head."""
        return self.head is not None and self.pos == self.head["size"]

    # ---------------------------------------------------------- alerts

    def _alert(self, text: str, evidence: dict | None = None) -> None:
        if evidence is not None:
            self.evidence.append({"when": int(time.time()), "what": text, **evidence})
            self.evidence = self.evidence[-MAX_EVIDENCE:]
        self.client.sys("ALERTA (log de chaves): " + text, "err")
        self.client.emit("kt_alert", text=text)

    def _fail(self, text: str, evidence: dict) -> None:
        """The log proved itself untrustworthy: keep the evidence, stop relying on it."""
        self.broken = text
        self._alert(text + " · o log deixou de ser usado; o primeiro contato volta a depender só do TOFU "
                    "e do /verify", evidence)
        self._save()

    # ------------------------------------------------------------ sync

    async def sync(self) -> None:
        """Read the latest head (and the new entries, for registered clients)."""
        if "kt" not in self.client.server_caps:
            self.available = False
            return
        async with self._lock:
            if self.broken:
                self.available = True
                return
            reply = await self.client.request({"t": "kt_head"})
            try:
                key = b64d(reply["key"], 32)
                head = self._parse_head(reply["head"])
            except MALFORMED:
                self._fail("o servidor mandou uma cabeça do log malformada", {"head": str(reply)[:300]})
                return
            if self.key is None:
                self.key = key
                self.client.sys(f"chave do log de chaves fixada (primeiro contato): {kt.key_fingerprint(key)}", "info")
            elif key != self.key:
                self._fail("a chave do log mudou", {"pinned": b64e(self.key), "presented": b64e(key)})
                return
            if not kt.verify_head(key, head["size"], head["root"], head["ts"], head["sig"]):
                self._fail("a cabeça do log não tem uma assinatura válida", {"head": self._dump_head(head)})
                return
            if self.head is not None and not await self._consistent(self.head, head):
                return
            self.head = head
            self.available = True
            if not self.client.guest:
                await self._scan()
            self._save()

    async def _consistent(self, old: dict, new: dict) -> bool:
        evidence = {"old": self._dump_head(old), "new": self._dump_head(new)}
        if new["size"] < old["size"]:
            self._fail("o log encolheu: entradas já publicadas sumiram", evidence)
            return False
        if new["size"] == old["size"]:
            if new["root"] != old["root"]:
                self._fail("duas cabeças assinadas com o mesmo tamanho e raízes diferentes", evidence)
                return False
            return True
        reply = await self.client.request({"t": "kt_consistency", "old": old["size"], "new": new["size"]})
        try:
            path = [b64d(p, 32) for p in reply["path"]]
        except MALFORMED:
            path = None
        if path is None or not kt.verify_consistency(old["size"], new["size"], old["root"], new["root"], path):
            self._fail("o log foi reescrito: a cabeça nova não é continuação da que este computador já viu", evidence)
            return False
        return True

    async def _scan(self) -> None:
        """Read the entries after the last one checked here; they must hash to the signed root."""
        size = self.head["size"]
        if self.pos > size:      # cannot happen after a consistent head; a damaged local file
            self.pos, self.frontier, self.index = 0, [], {}
        while self.pos < size:
            reply = await self.client.request({"t": "kt_entries", "start": self.pos})
            entries = reply.get("entries")
            if not isinstance(entries, list) or not entries:
                self._fail("o servidor não entregou as entradas do log", {"start": self.pos, "size": size})
                return
            for item in entries[:size - self.pos]:
                try:
                    data = b64d(item)
                    nick, ik, _day = kt.parse_entry(data)
                except MALFORMED:
                    self._fail("entrada malformada no log", {"index": self.pos})
                    return
                self.frontier = kt.compact_append(self.frontier, self.pos, kt.leaf_hash(data))
                self._seen(nick, ik, self.pos)
                self.pos += 1
        if kt.compact_root(self.frontier) != self.head["root"]:
            self._fail("as entradas entregues não batem com a cabeça assinada do log",
                       {"head": self._dump_head(self.head), "pos": self.pos})
            return
        if not self.client.guest:
            mine = self.index.get(self.client.key)
            if mine is None and "absent" not in self._said:
                self._said.add("absent")
                self._alert("o seu nick não está no log de chaves deste servidor",
                            {"nick": self.client.key, "size": size})
            elif mine is not None and mine[1] != self.client.identity.ik and "other" not in self._said:
                self._said.add("other")
                # our own registration lost to an earlier entry with another key
                self._alert("o log tem OUTRA chave como a primeira do seu nick: alguém pode estar se passando "
                            "por você", {"nick": self.client.key, "index": mine[0], "ik": b64e(mine[1])})

    def _seen(self, nick: str, ik: bytes, index: int) -> None:
        first = self.index.get(nick)
        if first is None:
            self.index[nick] = (index, ik)
            return
        if first[1] == ik:
            return
        evidence = {"nick": nick, "first": [first[0], b64e(first[1])], "second": [index, b64e(ik)]}
        if nick == self.client.key:
            self._alert(f"o servidor publicou OUTRA chave para o seu nick (entrada {index}): alguém pode estar "
                        "se passando por você para quem não conferiu", evidence)
        else:
            self._alert(f"o log tem duas chaves para {nick} (entradas {first[0]} e {index}): o servidor está "
                        f"apresentando uma chave falsa de {nick} para alguém", evidence)

    # ---------------------------------------------------------- checks

    def status(self, nick: str, ik: bytes) -> str:
        """What the log says about this binding, from what was already read."""
        if not self.usable:
            return OFF
        if not self.complete or self.client.guest:
            return UNCHECKED
        first = self.index.get(nick.lower())
        if first is None:
            return MISSING
        return OK if first[1] == ik else CONFLICT

    def entry_index(self, nick: str) -> int | None:
        first = self.index.get(nick.lower())
        return first[0] if first else None

    def check_proof(self, nick: str, ik: bytes, proof) -> str:
        """For anonymous sessions (no index): the inclusion proof sent with whois,
        against the last verified head."""
        if not self.usable or self.head is None:
            return OFF
        if not isinstance(proof, dict):
            return MISSING
        try:
            data = b64d(proof["entry"])
            entry_nick, entry_ik, _day = kt.parse_entry(data)
            index, size = proof["i"], proof["size"]
            path = [b64d(p, 32) for p in proof["path"]]
        except MALFORMED:
            return MISSING
        if entry_nick != nick.lower() or size != self.head["size"] or not isinstance(index, int):
            return UNCHECKED
        if not kt.verify_inclusion(kt.leaf_hash(data), index, size, path, self.head["root"]):
            return MISSING
        return OK if entry_ik == ik else CONFLICT
