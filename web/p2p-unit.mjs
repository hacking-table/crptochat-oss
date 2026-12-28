// Tests of the serverless page's own cryptography and link format, in Node (the
// browser flow is in p2p-e2e.mjs):
//
//   node --test web/p2p-unit.mjs       (after npm ci; needs no build)
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { EMOJI, Session, b64url, unb64url } from "./p2p/crypto.js";
import { MAX_CANDIDATES, decode, encode, isId, randomId, sdpFingerprint } from "./p2p/signal.js";
import { ml_kem768 } from "./p2p/kem.js";
import { MAX_FILE, PIECE, Pieces, fileName, fitsScreen, framesFor, jpegSize, readOffer, sizeText } from "./p2p/files.js";
import { cleanNick, cleanText, uniqueNick } from "./p2p/text.js";

const ids = ["aaaaaaaaaaaa", "bbbbbbbbbbbb"], fps = ["SHA-256 AA", "SHA-256 BB"];
const pair = (i = ids, f = fps, fSeenByR = f) => [
  new Session(true, { mine: i[0], theirs: i[1] }, { mine: f[0], theirs: f[1] }),
  new Session(false, { mine: i[1], theirs: i[0] }, { mine: fSeenByR[1], theirs: fSeenByR[0] })];

// run the handshake, with `tamper(msg)` on the way
async function shake(I, R, tamper = (m) => m) {
  let msg = await I.start(), to = R, next = I;
  while (msg) { msg = await to.handshake(JSON.parse(JSON.stringify(tamper(msg)))); [to, next] = [next, to]; }
  return [I, R];
}

test("handshake honesto: mesmos emojis, mensagens nos dois sentidos", async () => {
  const [I, R] = await shake(...pair());
  assert.deepEqual(I.sas, R.sas);
  assert.equal(I.sas.length, 6);
  for (let i = 0; i < 20; i++) {
    assert.deepEqual(await R.open(await I.seal({ i, text: "olá 🦊".repeat(i) })), { i, text: "olá 🦊".repeat(i) });
    assert.deepEqual(await I.open(await R.seal({ i })), { i });
  }
});

test("emojis: 64 diferentes, e os sorteados usam a faixa toda", async () => {
  assert.equal(EMOJI.length, 64);
  assert.equal(new Set(EMOJI.map((e) => e.icon)).size, 64);
  assert.equal(new Set(EMOJI.map((e) => e.name)).size, 64);
  const seen = Array.from({ length: 6 }, () => new Set());
  for (let i = 0; i < 40; i++) (await shake(...pair()))[0].sas.forEach((v, at) => seen[at].add(v));
  for (const s of seen) assert.ok(s.size > 15 && Math.max(...s) > 40 && Math.min(...s) < 24, [...s].join());
});

test("alguém no meio, com um handshake completo de cada lado: os emojis não batem", async () => {
  for (let i = 0; i < 20; i++) {
    const [I, midR] = await shake(...pair()), [midI, R] = await shake(...pair());
    assert.deepEqual(I.sas, midR.sas); assert.deepEqual(midI.sas, R.sas);
    assert.notDeepEqual(I.sas, R.sas);
  }
});

test("alguém no meio do DTLS que só repassa o handshake: cortado sem ninguém precisar conferir", async () => {
  await assert.rejects(shake(...pair(ids, fps, ["SHA-256 AA", "SHA-256 CC"])), /não confere/);
  await assert.rejects(shake(...pair(ids, fps, ["SHA-256 CC", "SHA-256 BB"])), /não confere/);
});

test("trocar as chaves depois do compromisso é recusado", async () => {
  const evil = pair()[0]; await evil.start();
  await assert.rejects(shake(...pair(), (m) => (m.t === "h3" ? { ...m, e: b64url(evil.point) } : m)), /compromisso/);
  await assert.rejects(shake(...pair(), (m) => (m.t === "h3" ? { ...m, k: b64url(evil.kem.publicKey) } : m)), /compromisso/);
  await assert.rejects(shake(...pair(), (m) => (m.t === "h3" ? { ...m, n: b64url(evil.nonce) } : m)), /compromisso/);
});

// The MACs would catch a swapped key too, but only while P-256 holds: the emoji must
// cover every public value, the ML-KEM keys of both ends included.
test("os emojis cobrem cada chave pública e cada número aleatório", async () => {
  for (const f of ["e", "k", "n"]) {
    const [I, R] = pair(), other = pair()[1], c = await I.start();
    const h2 = await R.handshake(c), swapped = await other.handshake(c);
    await R.handshake(await I.handshake({ ...h2, [f]: swapped[f] }));
    assert.notDeepEqual(I.nextSas, R.nextSas, `trocar ${f} de quem responde não mudou os emojis`);
  }
});

test("um bit trocado em qualquer campo do handshake derruba a ligação", async () => {
  for (const [t, f] of ["h1 c", "h2 e", "h2 k", "h2 n", "h3 e", "h3 k", "h3 n", "h3 c", "h4 c", "h4 m", "h5 m"].map((x) => x.split(" "))) {
    for (const at of [0, 0.5, 0.99]) {
      await assert.rejects(shake(...pair(), (m) => {
        if (m.t !== t) return m;
        const b = unb64url(m[f]); b[Math.floor(at * b.length)] ^= 1;
        return { ...m, [f]: b64url(b) };
      }), `${t}.${f} aceitou um bit trocado`);
    }
  }
});

test("handshake fora de ordem, repetido, malformado ou refletido é recusado", async () => {
  const [I, R] = pair();
  const h1 = await I.start();
  await assert.rejects(I.start());
  await assert.rejects(I.handshake(h1), /fora de ordem/);
  const h2 = await R.handshake(h1);
  await assert.rejects(R.handshake(h1), /fora de ordem/);
  for (const e of [null, 1, "", "!!!", "A".repeat(9999), {}, b64url(new Uint8Array(65))]) {
    const J = pair()[0]; await J.start();
    await assert.rejects(J.handshake({ ...h2, e }));
  }
  const K = pair()[0]; await K.start();
  await assert.rejects(K.handshake({ ...h2, e: b64url(K.point) }), /refletida/);
  await assert.rejects(I.seal({}), /não está pronta/);
});

// Whoever sends the ciphertext has seen everything else: if it counted for the
// emoji, they could try ciphertexts until the emoji matched.
test("os emojis já estão decididos antes do texto cifrado do ML-KEM", async () => {
  const [I, R] = pair();
  const h4 = await R.handshake(await I.handshake(await R.handshake(await I.start())));
  const before = [...I.nextSas];
  await I.handshake(h4);
  assert.deepEqual(I.sas, before);
});

test("mensagem repetida, fora de ordem, perdida, alterada ou refletida não abre", async () => {
  const ready = () => shake(...pair());
  let [I, R] = await ready();
  const one = await I.seal({ n: 1 });
  await R.open(one);
  await assert.rejects(R.open(one));
  [I, R] = await ready();
  await I.seal({ n: 1 });
  await assert.rejects(R.open(await I.seal({ n: 2 })));
  [I, R] = await ready();
  const bad = await I.seal({ n: 1 }); bad[5] ^= 1;
  await assert.rejects(R.open(bad));
  [I, R] = await ready();
  await assert.rejects(I.open(await I.seal({ n: 1 })));
});

// Both ends would agree just as well on a key without one of its parts, so
// nothing else here would notice.
test("a chave leva os três segredos: o P-256 e um ML-KEM para cada lado", async (t) => {
  const subtle = globalThis.crypto.subtle, seen = { ecdh: [], hkdf: [] };
  const { importKey, deriveBits } = Object.getPrototypeOf(subtle);
  subtle.deriveBits = async function (alg, ...rest) {
    const out = await deriveBits.call(this, alg, ...rest);
    if (alg.name === "ECDH") seen.ecdh.push(Buffer.from(out).toString("hex"));
    return out;
  };
  subtle.importKey = function (format, raw, alg, ...rest) {
    if (alg === "HKDF") seen.hkdf.push(Buffer.from(raw).toString("hex"));
    return importKey.call(this, format, raw, alg, ...rest);
  };
  t.after(() => { delete subtle.deriveBits; delete subtle.importKey; });
  const [I, R] = pair(), kem = {};
  await shake(I, R, (m) => {
    if (m.t === "h3") kem.toR = Buffer.from(ml_kem768.decapsulate(unb64url(m.c), R.kem.secretKey)).toString("hex");
    if (m.t === "h4") kem.toI = Buffer.from(ml_kem768.decapsulate(unb64url(m.c), I.kem.secretKey)).toString("hex");
    return m;
  });
  assert.notEqual(kem.toR, kem.toI);
  for (const k of Object.values(kem)) assert.ok(k.length === 64 && k !== "00".repeat(32));
  assert.deepEqual(seen.hkdf, [seen.ecdh[0] + kem.toR + kem.toI, seen.ecdh[0] + kem.toR + kem.toI]);
  assert.equal(seen.ecdh[0], seen.ecdh[1]);
  // and a renewal: the old root, a new P-256 secret, a new ML-KEM one
  const hex = (b) => Buffer.from(b).toString("hex"), root = hex(I.root);
  I.since = 0;
  const k2 = await R.control(await I.renewal());
  const fresh = hex(ml_kem768.decapsulate(unb64url(k2.c), I.kem.secretKey));
  await I.control(k2);
  assert.equal(seen.ecdh[2], seen.ecdh[3]);
  assert.ok(!seen.ecdh.slice(0, 2).includes(seen.ecdh[2]));
  assert.deepEqual(seen.hkdf.slice(2), [root + seen.ecdh[2] + fresh, root + seen.ecdh[2] + fresh]);
});

test("cada mensagem tem sua chave, e a anterior não fica guardada", async () => {
  const [I] = await shake(...pair());
  const a = await I.seal({ x: 1 }), raw = I.tx.raw, was = Uint8Array.from(raw);
  const b = await I.seal({ x: 1 });
  assert.notDeepEqual(a, b);
  assert.ok(raw.every((v) => v === 0));
  assert.notDeepEqual(I.tx.raw, was);
});

test("a chave se renova durante a conversa, com mensagens cruzando no caminho", async () => {
  const [I, R] = await shake(...pair()), gotI = [], gotR = [], roots = new Set();
  const toI = [], toR = [];                       // what is in flight, in order
  for (let i = 0; i < 400; i++) {
    toR.push(await I.seal({ i }));
    const renew = await I.renewal();
    if (renew) toR.push(await I.seal(renew));
    toI.push(await R.seal({ i }));
    if (i % 3) continue;                          // several messages of delay each way
    for (const [me, queue, back, got] of [[R, toR, toI, gotR], [I, toI, toR, gotI]]) {
      for (const f of queue.splice(0)) {
        const msg = await me.open(f), reply = await me.control(msg);
        if (reply === undefined) got.push(msg.i); else if (reply) back.push(await me.seal(reply));
      }
    }
    roots.add(b64url(I.root));
  }
  for (const f of toR.splice(0)) { const m = await R.open(f); if (await R.control(m) === undefined) gotR.push(m.i); }
  assert.deepEqual(gotR, Array.from({ length: 400 }, (_, i) => i));
  assert.deepEqual(gotI, Array.from({ length: gotI.length }, (_, i) => i));
  assert.ok(roots.size > 8, String(roots.size));
});

test("quem copiou o estado do aparelho uma vez perde o acesso na renovação seguinte", async () => {
  const [I, R] = await shake(...pair());
  const thief = { raw: Uint8Array.from(I.tx.raw), n: I.tx.n, root: Uint8Array.from(I.root) };
  // the thief walks the stolen chain as crypto.js does
  const walk = async (frame) => {
    const { subtle } = globalThis.crypto, k = await subtle.importKey("raw", thief.raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mk = await subtle.sign("HMAC", k, Uint8Array.of(1));
    thief.raw = new Uint8Array(await subtle.sign("HMAC", k, Uint8Array.of(2)));
    const iv = new Uint8Array(12); new DataView(iv.buffer).setUint32(8, thief.n++);
    return subtle.decrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode("crptochat p2p v4 msg") },
      await subtle.importKey("raw", mk, "AES-GCM", false, ["decrypt"]), frame);
  };
  const before = await I.seal({ s: 1 }); await R.open(before);
  await walk(before);                              // it does read what comes right after the theft
  I.since = 0;
  const k1 = await I.seal(await I.renewal()); await walk(k1);
  const k3 = await I.seal(await I.control(await I.open(await R.seal(await R.control(await R.open(k1))))));
  await walk(k3); assert.equal(await R.control(await R.open(k3)), null);
  const after = await I.seal({ s: 2 });
  assert.deepEqual(await R.open(after), { s: 2 });
  await assert.rejects(walk(after));
  assert.notDeepEqual(I.root, thief.root);
  assert.deepEqual(I.root, R.root);
});

test("troca de chave fora de hora, repetida ou malformada derruba a ligação", async () => {
  const [I, R] = await shake(...pair());
  for (const t of ["k1", "k2", "k3"]) await assert.rejects(I.control({ t }), /fora de ordem/);
  for (const t of ["k2", "k3"]) await assert.rejects(R.control({ t }), /fora de ordem/);
  R.since = 0;
  assert.equal(await R.renewal(), null);           // only one end starts, so they never cross
  assert.equal(await I.renewal(), null);           // not due yet
  I.since = 0;
  const k1 = await I.renewal();
  assert.equal(await I.renewal(), null);           // one at a time
  await assert.rejects(R.control({ ...k1, k: "AAAA" }), /inválido/);
  const [I2, R2] = await shake(...pair()); I2.since = 0;
  const first = await I2.renewal();
  await R2.control(first);
  await assert.rejects(R2.control(first), /fora de ordem/);
  assert.equal(await I2.control({ t: "m", text: "k1" }), undefined);
});

test("o tamanho cifrado não diz o tamanho da mensagem", async () => {
  const [I] = await shake(...pair());
  const size = async (n) => (await I.seal({ t: "m", text: "x".repeat(n) })).length;
  assert.equal(await size(1), await size(200));
  assert.equal((await size(3000) - 16) % 256, 0);
});

// made with Python's cryptography (OpenSSL): the key from the seed 00 01 … 3f, then encapsulated to it
const KAT = {
  pub: "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9",
  ss: "8d430ee55cb33264ccaf3d32e3dd2c23965709624c968a2a0a7155f10aa8c0e7",
  ct: "OVL9lB1l0rGzCK5FJK4BQ/pqnB8P7p9v8SdLeZJpmeeRE3ug03KenJ0s22s1AJox1j9VxENZI1cAU6sNUKDXS0NsjB5KTshnpJyRGx487YtKls" +
    "igM2FFuxmPGlyfdNXCU8qCg9PjcnR28cUbExEmOhmdZFAK9cO94xNnxzSCnfiwDrfs7ha25sKpjJPn2jqroH3oQCmP3PcyUGQXcOaD9FIUTZyK" +
    "Vr28HfyTHCcneTMrU1Kot65J2wNx4TSmTdysruhyuQSD2PtIp0GBm3X7xVpN0g4shz6pHzyfgiC72ZgjJriLj15b+v0WkbVUJmSRGEh5a7DCII" +
    "ABJEuXA7Inr5yJPogDaLFpbs9+nd8diGkXt54QYv66FYDXtUD511KIh2qhLVmR0zKMWDwLHGsTIqXdts6A86GeWhB7VSS99rQkHUlkktWMfEBq" +
    "6K3bzIH/XL/gwOiZfhq/cW+eUOASGUdLmsNmsT9Jn2n0sqeefR4S5oN9GdYIViXy5YxP0GtUBG0zXBo00+tiZYN8QlK3nDBgbyxbUj87eAMGr7" +
    "s30v5wCvyduxKmduBpx+Ur/XSgWA8Jy4sCnegjl3TXtLi1PLXDmMbCW/IFxrDzMyy07Mr20Z+pl+8LC3QxiOxauBn0WQf9Hdrfh5HYgN/4JvwA" +
    "4ejIvkXhdDZItukH8AUwpFQVzOZmp5DN58IHFKiM1Qqj+FE8qBeDQperwdfdgxjJHchDe3Inz+5V5Vf4pNjv7qtO74t/ANVYsyFNSii3Gy4IIP" +
    "d58UqZ8Ko4RbDddO+nYgdfSaW6q961/NJwZrQ3xFK7x6gKflbKVqoRhEl8RlXv8RLH6J10uBWUU10+BMogriPcBhS/ULPHWnYfQaXZ/orzxmB3" +
    "V/96qCaNq4okAA4o9GuOp4jMUBnUmLHz/ncXqXvmyGr+M0nqx3ZiHvdWl8BVhSkN1VbbohLlKLGkuL6LQIqOTY8V2xIM6XCuAl55RSIAGpyBsa" +
    "R/Kjc+c60iEJTyUWiJ5Q+sFpNGSiZGhR7RXHp3e1eRmZtKgjrfxHpqWdYBp46Hh4ZrvZYyROe/N4LL09TdPKuip65/wE0c3XZLkFISVgEmmqKt" +
    "srb97xAeF1WJpRRAN8X9wO2+poNHYCMA2MSRB7crOZrovZveI7wQPxV/edbbEan5iDjp+s6/nbKYUO8hGzdPev5z7HtpjTiSU+/b/Fl+V+Rxoq" +
    "oQWh9LPdXf7Q6DNZ2/5ZORB4XriKFPUELcwkAaDoJSHSXrubb272LRWPKnRxwzXeFebZzhSm8KFqpbUgmPpca3lyAdmYR+bVBwwkDVzMgfIm0u" +
    "C2KYOoJCKtH4bYvLggDjyi2JMF9abeshc6Uf3mKP20e870SBBnuRP4V7aattVSvd/n43JakU0fDGMwIe+NF8yUG2nPmr1imY6wvGldP5lU1PDK" +
    "Yyhz9CYQHT83gAljYw3Z8=",
};

test("ML-KEM-768 compatível com outra implementação (OpenSSL, pelo cryptography do Python)", () => {
  const keys = ml_kem768.keygen(Uint8Array.from({ length: 64 }, (_, i) => i));
  assert.equal(createHash("sha256").update(keys.publicKey).digest("hex"), KAT.pub);
  assert.equal(Buffer.from(ml_kem768.decapsulate(new Uint8Array(Buffer.from(KAT.ct, "base64")), keys.secretKey)).toString("hex"), KAT.ss);
});

// ------------------------------------------------------------ the links

const FP = Array.from({ length: 32 }, (_, i) => (i * 7 + 1 & 255).toString(16).padStart(2, "0").toUpperCase()).join(":");
const sdp = (cands, extra = "") => ["v=0", "o=- 46117 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0",
  "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0", ...cands.map((c) => "a=candidate:" + c),
  "a=ice-ufrag:4ZcD", "a=ice-pwd:2/1muCWoOi3uLifh0NuRHlXr", "a=ice-options:trickle", `a=fingerprint:sha-256 ${FP}`,
  "a=setup:actpass", "a=mid:0", "a=sctp-port:5000", "a=max-message-size:262144" + extra, ""].join("\r\n");
const CANDS = ["1 1 udp 2113937151 192.168.0.10 51000 typ host generation 0 network-cost 999",
  "2 1 UDP 2122252543 9b36eaac-bb2e-49bb-bb78-21c41c499900.local 40000 typ host",
  "3 1 udp 2113939711 2001:db8::1 51002 typ host", "4 1 tcp 1518280447 192.168.0.10 9 typ host tcptype active",
  "5 1 udp 1677729535 203.0.113.7 60000 typ srflx raddr 0.0.0.0 rport 0"];
const make = (over = {}) => encode({ kind: "offer", id: randomId(), from: randomId(), nick: "ana", expires: 1800000000, sdp: sdp(CANDS), ...over });

test("convite: ida e volta, curto, com o SDP escrito por quem recebe", async () => {
  const id = randomId(), from = randomId(), code = await make({ id, from });
  assert.ok(code.length < 320, String(code.length));
  const got = await decode(code);
  assert.deepEqual([got.kind, got.id, got.from, got.nick, got.expires, got.internet], ["offer", id, from, "ana", 1800000000, true]);
  assert.equal(sdpFingerprint(got.sdp), "SHA-256 " + FP);
  const c = [...got.sdp.matchAll(/^a=candidate:\S+ 1 udp \d+ (\S+) (\d+) typ (\S+)/gm)].map((m) => m.slice(1).join(" "));
  assert.deepEqual(c, ["203.0.113.7 60000 srflx", "192.168.0.10 51000 host",
    "9b36eaac-bb2e-49bb-bb78-21c41c499900.local 40000 host", "2001:0db8:0000:0000:0000:0000:0000:0001 51002 host"]);
  assert.ok(got.sdp.includes("a=ice-ufrag:4ZcD\r\na=ice-pwd:2/1muCWoOi3uLifh0NuRHlXr\r\n") && got.sdp.includes("a=setup:actpass"));
  assert.ok((await decode(await make({ kind: "answer" }))).sdp.includes("a=setup:active"));
  assert.equal((await decode(await make({ sdp: sdp(CANDS.slice(0, 1)) }))).internet, false);
});

test("convite cortado, com letra trocada ou de outra versão: recusado com o motivo", async () => {
  const code = await make();
  for (let n = 0; n < code.length; n += 3) await assert.rejects(decode(code.slice(0, n)));
  for (let i = 4; i < code.length - 1; i += 5) {
    await assert.rejects(decode(code.slice(0, i) + (code[i] === "A" ? "B" : "A") + code.slice(i + 1)), /alterado/);
  }
  await assert.rejects(decode("A".repeat(300)), /outra versão/);
  await assert.rejects(decode("A".repeat(100000)));
});

// a code with a valid checksum, but with `edit` done to the bytes under it
async function forged(edit, code) {
  let bytes = edit([...unb64url(code)].slice(0, -4));
  const sum = createHash("sha256").update(Uint8Array.from(bytes)).digest().subarray(0, 4);
  return b64url(Uint8Array.from([...bytes, ...sum]));
}

test("convite hostil não consegue escrever no SDP nem apontar para o próprio aparelho", async () => {
  const code = await make({ sdp: sdp(CANDS.slice(0, 1)) });
  const ufragAt = 56;                        // version, kind, id, from, expires, fingerprint
  await assert.rejects(decode(await forged((b) => {
    const evil = [...Buffer.from("abcd\r\na=fingerprint:sha-256 00")];
    assert.equal(b[ufragAt], 4);
    b.splice(ufragAt, 5, evil.length, ...evil); return b;
  }, code)), /inválido/);
  for (const ip of [[127, 0, 0, 1], [0, 0, 0, 0], [224, 0, 0, 1], [255, 255, 255, 255]]) {
    await assert.rejects(decode(await forged((b) => { b.splice(-6, 4, ...ip); return b; }, code)), /inválido/);
  }
  await assert.rejects(decode(await forged((b) => { b.push(0); return b; }, code)), /inválido/);      // left over
  const many = Array.from({ length: 40 }, (_, i) => `${i} 1 udp 1 10.0.0.${i + 1} 5000 typ host`);
  assert.equal((await decode(await make({ sdp: sdp([...many, CANDS[4]]) }))).sdp.match(/a=candidate/g).length, MAX_CANDIDATES);
  assert.ok((await decode(await make({ sdp: sdp([...many, CANDS[4]]) }))).internet);        // the public one is kept
});

test("fuzz: 20 mil convites adulterados com checksum válido, o SDP continua no molde", async () => {
  const LINE = new RegExp("^(v=0|o=- 1 1 IN IP4 127\\.0\\.0\\.1|s=-|t=0 0|a=group:BUNDLE 0|m=application 9 UDP/DTLS/SCTP webrtc-datachannel|" +
    "c=IN IP4 0\\.0\\.0\\.0|a=candidate:\\d+ 1 udp \\d+ [0-9a-f:.\\-local]+ \\d+ typ (host|srflx raddr (::|0\\.0\\.0\\.0) rport 0)|" +
    "a=ice-(ufrag|pwd):[A-Za-z0-9+/]+|a=fingerprint:sha-256 [0-9A-F]{2}(:[0-9A-F]{2}){31}|a=setup:(actpass|active)|a=mid:0|" +
    "a=sctp-port:5000|a=max-message-size:262144)$");
  const code = await make();
  let seed = 7, kept = 0;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return (seed >> 8) % n; };
  for (let i = 0; i < 20000; i++) {
    const evil = await forged((b) => {
      for (let k = 0; k <= rnd(3); k++) {
        const at = 1 + rnd(b.length - 1), what = rnd(4);
        if (what === 0) b.splice(at, 1); else if (what === 1) b.splice(at, 0, rnd(256)); else b[at] = rnd(256);
      }
      return b;
    }, code);
    let got;
    try { got = await decode(evil); } catch (e) { assert.ok(e.message.startsWith("código inválido") || /incompleto/.test(e.message), e.stack); continue; }
    kept++;
    for (const l of got.sdp.trimEnd().split("\r\n")) assert.match(l, LINE);
  }
  assert.ok(kept > 100, String(kept));
});

test("SDP próprio com dois certificados diferentes não vira convite", async () => {
  await assert.rejects(make({ sdp: sdp(CANDS, `\r\na=fingerprint:sha-256 ${FP.replace("01", "02")}`) }), /certificado/);
});

test("nome que só muda no invisível conta como repetido", () => {
  for (const same of ["ana", "Ana", "a na", "ana\uFE0F", "a\u180Bna", "an\u17B4a", "\u200Bana", "an\u00ADa", "ana\u{E0101}", "ａｎａ", "\u3164ana"]) {
    assert.match(uniqueNick(same, ["ana"]), / \(2\)$/, JSON.stringify(same));
  }
  assert.equal(uniqueNick("ana\uFE0F", ["ana", "ana (2)"]), "ana (3)");
  assert.equal(uniqueNick("bia", ["ana"]), "bia");
  assert.equal(uniqueNick("\uFE0F\u17B4 ", []), "anônimo");
  assert.equal(cleanNick({ toString: () => "ana" }), "");
  assert.equal([...cleanNick("🦊".repeat(50))].length, 20);
});

test("mensagem: uma linha só, sem corrida de espaços, e o emoji inteiro", () => {
  assert.equal(cleanText("oi" + " ".repeat(300) + "10:05 ana: x"), "oi 10:05 ana: x");
  assert.equal(cleanText("oi\u00A0\u3000\u200B \u2003\r\n\t10:05"), "oi 10:05");
  assert.equal(cleanText("❤\uFE0F"), "❤\uFE0F");
});

test("id de membro só é aceito como texto", () => {
  assert.ok(isId(randomId()));
  for (const v of [["aaaaaaaaaaaa"], { toString: () => "aaaaaaaaaaaa" }, null, 1e11, "aaaaaaaaaaaa\n", "curto"]) assert.ok(!isId(v));
});

test("nome de arquivo: sem pasta, sem truque de direção, e o fim sempre à vista", () => {
  assert.equal(fileName("../../etc/passwd"), "_.._etc_passwd");
  assert.equal(fileName("C:\\a\\b.txt"), "C__a_b.txt");
  assert.equal(fileName(".bashrc"), "bashrc");
  assert.equal(fileName("foto\u202Egpj.exe"), "fotogpj.exe");
  const long = fileName("foto.jpg" + "a".repeat(300) + ".exe");
  assert.ok(long.startsWith("foto.jpg") && long.endsWith(".exe") && long.length === 60, long);
  for (const v of ["", " . ", "\u200B", null, 7, ["a"], { toString: () => "x" }, "a".repeat(1001)]) assert.equal(fileName(v), "arquivo");
  assert.equal(sizeText(1536 * 1024), "1,5 MB");
});

test("oferta de arquivo: só com id, e tamanho dentro do limite", () => {
  const id = randomId();
  assert.deepEqual(readOffer({ id, name: "a.txt", size: 5, photo: 1 }), { id, name: "a.txt", size: 5, photo: false });
  assert.equal(readOffer({ id, name: "x.html", size: 5, photo: true }).name, "foto.jpg");
  assert.ok(readOffer({ id, name: "a", size: MAX_FILE }));
  for (const size of [0, -1, 1.5, "5", NaN, null, undefined, MAX_FILE + 1, Infinity]) assert.throws(() => readOffer({ id, name: "a", size }), /inválido/);
  assert.throws(() => readOffer({ id: ["aaaaaaaaaaaa"], name: "a", size: 5 }), /inválido/);
});

test("pedaços: cada um com o tamanho certo, e nada além do anunciado", () => {
  const whole = new Uint8Array(2 * PIECE + 5).map((_, i) => i * 7), cut = (a, b) => b64url(whole.subarray(a, b));
  const p = new Pieces(whole.length);
  assert.equal(p.add(cut(0, PIECE)), false);
  for (const bad of [cut(0, PIECE - 1), cut(0, 5), "", "!!!", null, ["AAAA"], "A".repeat(3 * PIECE)]) assert.throws(() => p.add(bad));
  assert.equal(p.add(cut(PIECE, 2 * PIECE)), false);
  assert.throws(() => p.add(cut(0, 6)));
  assert.equal(p.add(cut(2 * PIECE, whole.length)), true);
  assert.deepEqual(Buffer.concat(p.parts), Buffer.from(whole));
  assert.throws(() => p.add(cut(0, 1)));
  assert.throws(() => p.add(""));
  assert.ok(framesFor(MAX_FILE) >= Math.ceil(MAX_FILE / PIECE) * 1.04);
});

test("um pedaço cabe numa mensagem da página", async () => {
  const [I] = await shake(...pair());
  assert.ok((await I.seal({ t: "fd", id: randomId(), d: b64url(new Uint8Array(PIECE).fill(255)) })).length < 24000);
});

test("tamanho declarado de um JPEG é lido antes de abrir a imagem", () => {
  const sof = (w, h, kind = 0xc0) => [0xff, kind, 0, 17, 8, h >> 8, h & 255, w >> 8, w & 255, 3, ...Array(9).fill(1)];
  const app = (n) => [0xff, 0xe1, (n + 2) >> 8, (n + 2) & 255, ...Array(n).fill(0xff)];
  const size = (...parts) => jpegSize(Uint8Array.from([0xff, 0xd8, ...parts.flat()]));
  assert.deepEqual(size(app(300), sof(640, 480)), { width: 640, height: 480 });
  assert.deepEqual(size([0xff, 0xc4, 0, 3, 0], sof(60000, 60000, 0xc2)), { width: 60000, height: 60000 });
  assert.ok(fitsScreen({ width: 2048, height: 1 }));
  for (const bad of [{ width: 2049, height: 1 }, { width: 1, height: 60000 }, { width: 0, height: 5 }, null]) assert.ok(!fitsScreen(bad));
  assert.equal(size([0xff, 0xda, 0, 4, 0, 0], sof(1, 1)), null);
  assert.equal(size([0xff, 0xe1, 0, 0], sof(1, 1)), null);
  assert.equal(size(sof(1, 1).slice(0, 18)), null);
  assert.equal(size([0xff, 0xc0, 0, 7, 8, 0, 1, 0, 1, 0, 0, 0]), null);
  // a marker with no length before a huge size: read as if it had one, it leads to a
  // small size put further on, where the browser never looks
  const lead = [0x01, 0xff, ...Array.from({ length: 10 }, (_, i) => 0xd0 + i), 0xc8, 0xcc, 0xdc, 0xf0, 0x02];
  for (const kind of lead) {
    const bytes = new Uint8Array(65536);
    bytes.set([0xff, 0xd8, 0xff, kind, ...sof(60000, 60000)]);
    bytes.set(sof(10, 10), 2 + 2 + 0xffc0);
    assert.equal(jpegSize(bytes), null, kind.toString(16));
  }
  assert.equal(jpegSize(new Uint8Array()), null);
  assert.equal(jpegSize(new TextEncoder().encode("<svg xmlns='x' width='9' height='9'/>")), null);
});

test("renovação: um k2 antes de o k1 sair é recusado, e não estraga nada", async () => {
  const [I, R] = await shake(...pair());
  for (let i = 0; i < 50; i++) await R.open(await I.seal({ i }));
  assert.ok(I.due && !R.due);
  const making = I.renewal();
  await assert.rejects(I.control({ t: "k2", e: "A".repeat(87), c: "A".repeat(1451) }), /fora de ordem/);
  assert.ok(!I.due);
  const k2 = await R.control(await R.open(await I.seal(await making)));
  const k3 = await I.control(await I.open(await R.seal(k2)));
  await R.control(await R.open(await I.seal(k3)));
  assert.deepEqual(await R.open(await I.seal({ ok: 1 })), { ok: 1 });
  await assert.rejects(I.control({ t: "k2" }), /fora de ordem/);
});
