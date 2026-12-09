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

Split view (a server showing different logs to different people) is caught by
gossip: now and then a message, encrypted end to end, carries the last head the
sender saw. Two heads signed by the same log key that are not one the
continuation of the other are proof, and need nobody's word. The same check
runs on heads published by an auditor (``python -m crptochat.kt audit``).
"""

from __future__ import annotations

import asyncio
import time

from . import kt, vrf
from .protocol import ProtocolError, b64d, b64e

# What a binding looks like to the client, as seen from the log.
OK = "ok"                 # the log has this key as the (first) key of the nick
CONFLICT = "conflict"     # the log has another key for the nick
MISSING = "missing"       # the log does not have the nick at all
UNCHECKED = "unchecked"   # not known yet (anonymous session without proof, log not read)
LOOKUP = "lookup"         # the log names nicks by VRF and this one's index is not known here yet
OFF = "off"               # this server has no log, or the log already proved bad

# what bad data from the server, a peer or a damaged file raises (b64d raises ProtocolError)
MALFORMED = (KeyError, TypeError, ValueError, ProtocolError)

MAX_EVIDENCE = 20
SYNC_INTERVAL = 600       # seconds between two reads of the log while connected
GOSSIP_EVERY = 3600       # seconds between two heads sent to the same contact or channel (unless it grew)
GOSSIP_CHECK_EVERY = 60   # seconds between two checks of heads received from the same person
WITNESS_MAX_AGE = 86400   # a cosignature older than this (seconds) no longer counts toward the quorum
MAX_WITNESSES = 16
SAVE_DELAY = 2.0          # seconds a newly learned VRF index may wait before key_log.json is written
MAX_PROVEN = 4096         # VRF proofs remembered as already checked


class KeyLog:
    def __init__(self, client):
        self.client = client
        self.available = False           # the server announced the log and answered
        self._lock = asyncio.Lock()
        self._said: set[str] = set()      # alerts about our own nick already shown in this run
        self._gossiped: dict[str, tuple[int, float]] = {}   # target -> (size sent, when)
        self._heard: dict[str, float] = {}                  # who sent a head -> when it was checked
        self._other_keys: set[bytes] = set()                 # other log keys people said they see
        self._proven: dict[tuple[bytes, str, str], bytes] = {}   # (VRF key, nick, proof) -> index, checked
        self._save_handle: asyncio.TimerHandle | None = None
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
            self.witnesses = [b64d(w, 32) for w in s.get("witnesses", [])][:MAX_WITNESSES]
            self.quorum = max(1, int(s.get("quorum", 1)))
            self.vrf_key = b64d(s["vrf_key"], 32) if s.get("vrf_key") else None
            self.names = {str(n): b64d(i, kt.INDEX_LEN) for n, i in dict(s.get("names", {})).items()}
            self._written = s
        except MALFORMED:
            # a damaged local file: start over (the server is checked again from scratch)
            self.key, self.head, self.pos, self.frontier, self.index = None, None, 0, [], {}
            self.broken, self.evidence = None, []
            self.witnesses, self.quorum = [], 1
            self.vrf_key, self.names = None, {}
            self._written = None
        self.witnessed: list[dict] = []     # valid, fresh cosignatures of the configured witnesses
        self._told_unwitnessed = False

    def _save(self) -> None:
        """Write the state now, unless the file already has exactly this state.
        Everything that is evidence (heads, the read position, alerts, the
        broken flag) goes through here as soon as it changes."""
        self._cancel_save()
        state = self._state()
        if state == self._written:
            return
        self.client.store.save_kt_state(state)
        self._written = state

    def _save_soon(self) -> None:
        """Write within SAVE_DELAY seconds: for VRF indexes just learned, which a
        burst of contacts brings by the dozen. Losing them in a crash costs only
        checking their proofs again; they carry no evidence."""
        if self._save_handle is not None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._save()
            return
        self._save_handle = loop.call_later(SAVE_DELAY, self.flush)

    def flush(self) -> None:
        """Write what is waiting (on close, or when SAVE_DELAY is up)."""
        self._save_handle = None
        self._save()

    def _cancel_save(self) -> None:
        if self._save_handle is not None:
            self._save_handle.cancel()
            self._save_handle = None

    def _state(self) -> dict:
        return {
            "key": b64e(self.key) if self.key else None,
            "head": self._dump_head(self.head) if self.head else None,
            "pos": self.pos,
            "frontier": [b64e(h) for h in self.frontier],
            "index": {n: [i, b64e(ik)] for n, (i, ik) in self.index.items()},
            "broken": self.broken,
            "evidence": self.evidence[-MAX_EVIDENCE:],
            "witnesses": [b64e(w) for w in self.witnesses],
            "vrf_key": b64e(self.vrf_key) if self.vrf_key else None,
            "names": {n: b64e(i) for n, i in self.names.items()},
            "quorum": self.quorum,
        }

    async def reset(self) -> None:
        """Forget everything about this server's log (after a legitimate reset
        of the server, confirmed with its operator). The witnesses chosen by the
        user are kept."""
        async with self._lock:          # never in the middle of a read of the log
            witnesses, quorum = self.witnesses, self.quorum
            self._cancel_save()
            self.client.store.save_kt_state(None)
            self._proven.clear()
            self._load()
            if witnesses:
                self.witnesses, self.quorum = witnesses, quorum
                self._save()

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
            if not self._pin_vrf(reply.get("vrf")):
                return
            self.head = head
            self.available = True
            if not self.client.guest:
                await self._learn_own_name()
                await self._scan()
            if not self.broken:
                await self._check_cosigs(reply.get("cosigs"))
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
                    name, ik, _day = kt.parse_entry(data)
                except MALFORMED:
                    self._fail("entrada malformada no log", {"index": self.pos})
                    return
                self.frontier = kt.compact_append(self.frontier, self.pos, kt.leaf_hash(data))
                self._seen(kt.entry_key(name), ik, self.pos)
                self.pos += 1
        if kt.compact_root(self.frontier) != self.head["root"]:
            self._fail("as entradas entregues não batem com a cabeça assinada do log",
                       {"head": self._dump_head(self.head), "pos": self.pos})
            return
        for nick in list(self.names):
            self._cross_check(nick)          # a kt2 entry may have just joined a kt1 one
        if not self.client.guest:
            mine = self._first(self.client.key)
            if mine is None and self.vrf_key is not None and self.client.key not in self.names:
                pass         # cannot tell yet: the server did not give the VRF proof of our nick (already said)
            elif mine is None and "absent" not in self._said:
                self._said.add("absent")
                self._alert("o seu nick não está no log de chaves deste servidor",
                            {"nick": self.client.key, "size": size})
            elif mine is not None and mine[1] != self.client.identity.ik and "other" not in self._said:
                self._said.add("other")
                # our own registration lost to an earlier entry with another key
                self._alert("o log tem OUTRA chave como a primeira do seu nick: alguém pode estar se passando "
                            "por você", {"nick": self.client.key, "index": mine[0], "ik": b64e(mine[1])})

    def _seen(self, key: str, ik: bytes, index: int) -> None:
        first = self.index.get(key)
        if first is None:
            self.index[key] = (index, ik)
            return
        if first[1] == ik:
            return
        nick = self._name_of(key)
        evidence = {"nick": nick, "entry": key, "first": [first[0], b64e(first[1])], "second": [index, b64e(ik)]}
        if nick == self.client.key:
            self._alert(f"o servidor publicou OUTRA chave para o seu nick (entrada {index}): alguém pode estar "
                        "se passando por você para quem não conferiu", evidence)
        else:
            self._alert(f"o log tem duas chaves para {nick} (entradas {first[0]} e {index}): o servidor está "
                        f"apresentando uma chave falsa de {nick} para alguém", evidence)

    # ------------------------------------------------------ VRF names

    def _pin_vrf(self, announce) -> bool:
        """The VRF key comes signed by the log key and is pinned with it."""
        if announce is None:
            return True                   # a server from before phase 5b: kt1 entries only
        try:
            key, sig = b64d(announce["key"], 32), b64d(announce["sig"], 64)
        except MALFORMED:
            self._fail("o servidor mandou a chave do VRF malformada", {"vrf": str(announce)[:200]})
            return False
        if not kt.verify_vrf_key(self.key, key, sig):
            self._fail("a chave do VRF não está assinada pela chave do log", {"vrf": announce})
            return False
        if self.vrf_key is None:
            self.vrf_key = key
        elif key != self.vrf_key:
            self._fail("a chave do VRF do log mudou", {"pinned": b64e(self.vrf_key), "presented": b64e(key)})
            return False
        return True

    def learn_name(self, nick: str, proof) -> bool:
        """Check a VRF proof for ``nick`` and remember its index. False if there is
        no VRF key or the proof is not valid for this nick."""
        if self.vrf_key is None or not isinstance(proof, str):
            return False
        nick = nick.lower()
        seen = (self.vrf_key, nick, proof)
        index = self._proven.get(seen)
        if index is None:
            # the same proof for the same nick and key always gives the same answer:
            # checked once per run, however many times whois or a recheck brings it
            try:
                output = vrf.verify(self.vrf_key, kt.vrf_alpha(nick), b64d(proof, vrf.PROOF_LEN))
            except MALFORMED:
                return False
            if output is None:
                return False
            index = kt.vrf_index(output)
            if len(self._proven) >= MAX_PROVEN:
                self._proven.clear()
            self._proven[seen] = index
        if self.names.get(nick) != index:
            self.names[nick] = index
            alerts = len(self._said)
            self._cross_check(nick)
            if len(self._said) != alerts:
                self._save()             # it raised an alert with evidence: on disk right away
            else:
                self._save_soon()
        return True

    def learn_from(self, nick: str, proof) -> None:
        """The proof that comes with whois carries the VRF proof of the nick."""
        if isinstance(proof, dict) and "vrf" in proof:
            self.learn_name(nick, proof["vrf"])

    async def _learn_own_name(self) -> None:
        nick = self.client.key
        if self.vrf_key is None or nick in self.names:
            return
        try:
            reply = await self.client.request({"t": "kt_proof", "nick": nick})
        except Exception:      # noqa: BLE001 - reported below, the read goes on
            reply = {}
        proof = reply.get("kt") if isinstance(reply, dict) else None
        if not self.learn_name(nick, proof.get("vrf") if isinstance(proof, dict) else None) \
                and "own_vrf" not in self._said:
            self._said.add("own_vrf")
            self._alert("o servidor não deu uma prova VRF válida do seu nick: não dá para conferir se ele "
                        "publicou outra chave para você", {"nick": nick, "reply": str(reply)[:300]})

    def _keys(self, nick: str) -> list[str]:
        nick = nick.lower()
        keys = [nick]
        if nick in self.names:
            keys.append(kt.entry_key(self.names[nick]))
        return keys

    def _first(self, nick: str) -> tuple[int, bytes] | None:
        """The first entry of a nick, in either format."""
        found = [self.index[k] for k in self._keys(nick) if k in self.index]
        return min(found) if found else None

    def _name_of(self, key: str) -> str:
        if not key.startswith("vrf:"):
            return key
        for nick, index in self.names.items():
            if kt.entry_key(index) == key:
                return nick
        return f"um nick (VRF {key[4:20]}…)"

    def _cross_check(self, nick: str) -> None:
        """A nick with a kt1 entry and a kt2 entry with another key: a second entry."""
        nick = nick.lower()
        if nick not in self.names or f"cross:{nick}" in self._said:
            return
        old, new = self.index.get(nick), self.index.get(kt.entry_key(self.names[nick]))
        if old is None or new is None or old[1] == new[1]:
            return
        self._said.add(f"cross:{nick}")
        first, second = sorted([old, new])
        evidence = {"nick": nick, "first": [first[0], b64e(first[1])], "second": [second[0], b64e(second[1])]}
        if nick == self.client.key:
            self._alert(f"o servidor publicou OUTRA chave para o seu nick (entrada {second[0]}, indexada por "
                        "VRF): alguém pode estar se passando por você para quem não conferiu", evidence)
        else:
            self._alert(f"o log tem duas chaves para {nick} (entradas {first[0]} e {second[0]}): o servidor "
                        f"está apresentando uma chave falsa de {nick} para alguém", evidence)

    # ---------------------------------------------------------- checks

    def status(self, nick: str, ik: bytes) -> str:
        """What the log says about this binding, from what was already read."""
        if not self.usable:
            return OFF
        if not self.complete or self.client.guest:
            return UNCHECKED
        first = self._first(nick)
        if first is None:
            # the entry may be under a VRF index this client has not learned yet
            return LOOKUP if self.vrf_key is not None and nick.lower() not in self.names else MISSING
        return OK if first[1] == ik else CONFLICT

    def entry_index(self, nick: str) -> int | None:
        first = self._first(nick)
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
            entry_name, entry_ik, _day = kt.parse_entry(data)
            index, size = proof["i"], proof["size"]
            path = [b64d(p, 32) for p in proof["path"]]
        except MALFORMED:
            return MISSING
        if isinstance(entry_name, bytes):
            # a kt2 entry: the VRF proof says whether that index is this nick's
            self.learn_from(nick, proof)
            if self.names.get(nick.lower()) != entry_name:
                return MISSING
        elif entry_name != nick.lower():
            return UNCHECKED
        if size != self.head["size"] or not isinstance(index, int):
            return UNCHECKED
        if not kt.verify_inclusion(kt.leaf_hash(data), index, size, path, self.head["root"]):
            return MISSING
        return OK if entry_ik == ik else CONFLICT

    # ---------------------------------------------------------- gossip

    def head_for(self, target: str) -> dict | None:
        """The head to attach to a message to ``target`` ("#chan" or "@nick"),
        when one is due: the first message of the session, then once an hour or
        when the log grew. A log already out of use here still sends its last
        head: it carries the log's signature and helps the others catch it too."""
        if not self.available or self.head is None or self.key is None:
            return None
        now = time.monotonic()
        last = self._gossiped.get(target)
        if last and last[0] == self.head["size"] and now - last[1] < GOSSIP_EVERY:
            return None
        self._gossiped[target] = (self.head["size"], now)
        return {"key": b64e(self.key), **self._dump_head(self.head)}

    def heard(self, nick: str, data) -> None:
        """A head that came inside a message from ``nick``: check it in the background."""
        if not self.usable or self.head is None or not isinstance(data, dict):
            return
        now = time.monotonic()
        if now - self._heard.get(nick.lower(), -GOSSIP_CHECK_EVERY) < GOSSIP_CHECK_EVERY:
            return
        self._heard[nick.lower()] = now
        self.client.spawn(self._check_heard(nick, data))

    async def _check_heard(self, nick: str, data: dict) -> None:
        try:
            await self.compare(data, f"{nick} (numa mensagem cifrada)")
        except Exception as exc:      # noqa: BLE001 - a peer's message must never break the client
            self.client.sys(f"log de chaves: não deu para conferir a cabeça que {nick} mandou ({exc})", "info")

    async def compare(self, data: dict, who: str) -> str | None:
        """Compare a head someone else saw with ours. Returns the failure, if any.

        Only heads signed by the pinned log key count: anybody can sign a head
        with a key of their own, so another key is only a warning."""
        try:
            key = b64d(data["key"], 32)
            head = self._parse_head(data)
        except MALFORMED:
            return None
        if self.key is None or not self.usable:
            return None
        if key != self.key:
            if kt.verify_head(key, head["size"], head["root"], head["ts"], head["sig"]) \
                    and key not in self._other_keys:
                self._other_keys.add(key)
                self.client.sys(f"log de chaves: {who} vê este servidor com OUTRA chave do log "
                                f"({kt.key_fingerprint(key)[:16]}…). Se o servidor for o mesmo, alguém está vendo "
                                "um log diferente; confirme a chave do log com o operador", "warn")
            return None
        if not kt.verify_head(key, head["size"], head["root"], head["ts"], head["sig"]):
            return None
        if head["size"] > self.head["size"]:
            await self.sync()                   # it may simply be newer than our last read
            if not self.usable:
                return self.broken
        async with self._lock:
            mine = self.head
            evidence = {"who": who, "mine": self._dump_head(mine), "theirs": self._dump_head(head)}
            text = f"visão dividida: o log que {who} viu não é o mesmo que o servidor mostra a você"
            if head["size"] == mine["size"]:
                if head["root"] != mine["root"]:
                    self._fail(text + " (mesmo tamanho, raízes diferentes)", evidence)
                    return self.broken
                return None
            if head["size"] > mine["size"]:
                # the server signed a bigger log for them than the latest it hands us
                self._fail(text + f" (o servidor já assinou {head['size']} entradas, e para você mostra "
                           f"{mine['size']})", evidence)
                return self.broken
            reply = await self.client.request({"t": "kt_consistency", "old": head["size"], "new": mine["size"]})
            try:
                path = [b64d(p, 32) for p in reply["path"]]
            except MALFORMED:
                path = None
            if path is None or not kt.verify_consistency(head["size"], mine["size"], head["root"], mine["root"],
                                                         path):
                self._fail(text + " (a cabeça dele não é um começo da sua)", evidence)
                return self.broken
            return None

    # -------------------------------------------------------- witnesses

    def add_witness(self, key: bytes) -> bool:
        if key in self.witnesses:
            return False
        if len(self.witnesses) >= MAX_WITNESSES:
            raise ValueError(f"no máximo {MAX_WITNESSES} testemunhas")
        self.witnesses.append(key)
        self._told_unwitnessed = False
        self._save()
        return True

    def remove_witness(self, key: bytes) -> bool:
        if key not in self.witnesses:
            return False
        self.witnesses.remove(key)
        self.quorum = max(1, min(self.quorum, len(self.witnesses) or 1))
        self._save()
        return True

    def set_quorum(self, value: int) -> None:
        if not 1 <= value <= max(1, len(self.witnesses)):
            raise ValueError(f"o quórum vai de 1 até o número de testemunhas ({len(self.witnesses)})")
        self.quorum = value
        self._told_unwitnessed = False
        self._save()

    @property
    def unwitnessed(self) -> bool:
        """Witnesses are configured and fewer than the quorum vouch for this log."""
        return bool(self.witnesses) and len(self.witnessed) < self.quorum

    async def _check_cosigs(self, cosigs) -> None:
        """Each configured witness says which head it saw: ours has to extend it.
        Called with the lock held, right after a new head was accepted."""
        self.witnessed = []
        if not self.witnesses:
            return
        now_ms = int(time.time() * 1000)
        seen: set[bytes] = set()
        for item in cosigs if isinstance(cosigs, list) else []:
            try:
                witness = b64d(item["witness"], 32)
                size, ts = item["size"], item["ts"]
                root, sig = b64d(item["root"], 32), b64d(item["sig"], 64)
                if not isinstance(size, int) or isinstance(size, bool) or not isinstance(ts, int):
                    continue
            except MALFORMED:
                continue
            if witness not in self.witnesses or witness in seen:
                continue
            if not kt.verify_cosign(witness, self.key, size, root, ts, sig):
                continue                    # not this witness's word: ignored, it just does not count
            seen.add(witness)
            mine = self.head
            evidence = {"witness": b64e(witness), "cosigned": {"size": size, "root": b64e(root), "ts": ts,
                                                               "sig": b64e(sig)},
                        "mine": self._dump_head(mine)}
            name = kt.key_fingerprint(witness)[:16]
            if size > mine["size"] or (size == mine["size"] and root != mine["root"]):
                self._fail(f"visão dividida: a testemunha {name}… cossinou um log que não é o que o servidor "
                           "mostra a você", evidence)
                return
            if size < mine["size"]:
                reply = await self.client.request({"t": "kt_consistency", "old": size, "new": mine["size"]})
                try:
                    path = [b64d(p, 32) for p in reply["path"]]
                except MALFORMED:
                    path = None
                if path is None or not kt.verify_consistency(size, mine["size"], root, mine["root"], path):
                    self._fail(f"visão dividida: o log que o servidor mostra a você não é continuação do que a "
                               f"testemunha {name}… cossinou", evidence)
                    return
            if now_ms - ts <= WITNESS_MAX_AGE * 1000:
                self.witnessed.append({"witness": b64e(witness), "size": size, "ts": ts})
        if self.unwitnessed and not self._told_unwitnessed:
            self._told_unwitnessed = True
            self.client.sys(f"log de chaves: só {len(self.witnessed)} de {self.quorum} testemunha(s) "
                            "cossinaram recentemente o log que o servidor mostra a você. Pode ser só uma "
                            "testemunha fora do ar; se continuar, o servidor pode estar mostrando um log que "
                            "ninguém mais vê (/log)", "warn")
