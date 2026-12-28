// The end-to-end layer of the serverless page, inside each WebRTC data channel.
//
// DTLS already encrypts the channel. This adds what DTLS in a browser does not
// promise: a post-quantum hybrid key (traffic recorded today stays closed even if
// elliptic curves fall later), a new key for every message, hidden message sizes,
// and a check short enough that two people really do it.
//
// Handshake (I made the offer, R answered it; everything is fresh for each link):
//
//   I -> R  h1  SHA-256(I's keys and nonce)            the commitment
//   R -> I  h2  R's P-256 and ML-KEM-768 keys, nonce
//   I -> R  h3  I's keys and nonce, ciphertext to R    opens the commitment
//   R -> I  h4  ciphertext to I, MAC
//   I -> R  h5  MAC
//
// The emoji are a hash of all four public keys, both nonces, both ids and the DTLS
// certificates each end sees. Someone in the middle must pick their keys towards
// both ends before learning the nonces that decide the emoji (that is what the
// commitment is for), so they cannot search for a match offline: they get one try in
// 2^36 per connection, and a miss shows. The ML-KEM ciphertexts are left out of the
// emoji on purpose: whoever sends one has already seen everything else and could
// search with it. The MACs bind them instead.
//
// The key needs all three secrets: P-256 and one ML-KEM secret towards each end. Only
// the holder of a public key the emoji covered can open the ciphertext sent to it, so
// with the emoji checked, both ends are authenticated post-quantum too.
//
// During the conversation the key is renewed (k1, k2, k3, inside the cipher): someone
// who copied the state of a device once, and then only listens, is locked out again.
//
// What this does not do: the emoji check authenticates; without it, the first
// contact is only as good as the way the links travelled.

import { ml_kem768 } from "./kem.js";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const ECDH = { name: "ECDH", namedCurve: "P-256" };
const POINT = 65, NONCE = 32, KEM_PUB = 1184, KEM_CT = 1088, HASH = 32;
const PAD = 256;                      // every message is padded to a multiple of this
const MAX_PLAIN = 64 * 1024;
const RENEW_COUNT = 50;               // the key is renewed after this many messages (both ways)
const RENEW_MS = 10 * 60000;          // or this long, at the next message

export const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const unb64url = (text) => {
  const s = text.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(s + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
};

function field(value, length) {
  if (typeof value !== "string" || value.length > 4 * length || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("handshake inválido");
  const bytes = unb64url(value);
  if (bytes.length !== length) throw new Error("handshake inválido");
  return bytes;
}

const random = (n) => crypto.getRandomValues(new Uint8Array(n));

// Unambiguous: every part goes in with its length.
async function hash(label, ...parts) {
  const all = [enc.encode(label), ...parts.map((p) => (typeof p === "string" ? enc.encode(p) : p))];
  const out = new Uint8Array(all.reduce((n, p) => n + 4 + p.length, 0));
  const view = new DataView(out.buffer);
  let at = 0;
  for (const p of all) { view.setUint32(at, p.length); out.set(p, at + 4); at += 4 + p.length; }
  return new Uint8Array(await subtle.digest("SHA-256", out));
}

function same(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

const hmacKey = (raw) => subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
const hmac = async (key, data) => new Uint8Array(await subtle.sign("HMAC", key, data));

// One direction of a link. Each message moves the chain forward through HMAC, which
// does not go back: an old key cannot be worked out from the current state.
class Chain {
  constructor(raw) { this.raw = raw; this.n = 0; }
  async next() {
    const ck = await hmacKey(this.raw);
    const mk = await hmac(ck, Uint8Array.of(1));
    const following = await hmac(ck, Uint8Array.of(2));
    this.raw.fill(0);
    this.raw = following;
    const key = await subtle.importKey("raw", mk, "AES-GCM", false, ["encrypt", "decrypt"]);
    mk.fill(0);
    const count = new Uint8Array(12);
    new DataView(count.buffer).setUint32(8, this.n++);
    return [key, { name: "AES-GCM", iv: count, additionalData: enc.encode("crptochat p2p v4 msg"), tagLength: 128 }];
  }
}

// `ids` and `fps`: { mine, theirs }, what this end knows of the link: the member ids
// and the DTLS certificate fingerprints.
export class Session {
  constructor(initiator, ids, fps) {
    this.initiator = initiator;
    const order = ({ mine, theirs }) => (initiator ? [mine, theirs] : [theirs, mine]);
    this.context = [...order(ids), ...order(fps)];
    this.ready = false;
    this.sas = null;                  // 6 numbers, 0-63: the emoji
    this.step = 0;
    this.nonce = random(NONCE);
  }

  async #keys() {
    this.kem = ml_kem768.keygen();
    this.pair = await subtle.generateKey(ECDH, false, ["deriveBits"]);
    this.point = new Uint8Array(await subtle.exportKey("raw", this.pair.publicKey));
  }

  // the first message (I only)
  async start() {
    if (!this.initiator || this.step !== 0) throw new Error("handshake inválido");
    this.step = 1;
    await this.#keys();
    this.commit = await hash("crptochat p2p v4 commit", this.point, this.kem.publicKey, this.nonce);
    return { t: "h1", c: b64url(this.commit) };
  }

  // A handshake message in, the reply out (null when there is none). Any error
  // means the link must be closed: there is no retry and no weaker mode.
  async handshake(msg) {
    const expected = this.initiator ? { 1: "h2", 2: "h4" } : { 0: "h1", 1: "h3", 2: "h5" };
    if (this.ready || msg.t !== expected[this.step]) throw new Error("handshake fora de ordem");
    this.step++;
    if (msg.t === "h1") {
      this.commit = field(msg.c, HASH);
      await this.#keys();
      return { t: "h2", e: b64url(this.point), k: b64url(this.kem.publicKey), n: b64url(this.nonce) };
    }
    if (msg.t === "h2") {
      const theirs = [field(msg.e, POINT), field(msg.k, KEM_PUB), field(msg.n, NONCE)];
      this.shared = await this.#agree(this.pair, this.point, theirs[0]);
      await this.#seen(theirs, [this.point, this.kem.publicKey, this.nonce]);
      this.toR = ml_kem768.encapsulate(theirs[1]);
      return { t: "h3", e: b64url(this.point), k: b64url(this.kem.publicKey), n: b64url(this.nonce), c: b64url(this.toR.cipherText) };
    }
    if (msg.t === "h3") {
      const theirs = [field(msg.e, POINT), field(msg.k, KEM_PUB), field(msg.n, NONCE)], ct = field(msg.c, KEM_CT);
      if (!same(this.commit, await hash("crptochat p2p v4 commit", ...theirs))) throw new Error("compromisso não confere");
      this.shared = await this.#agree(this.pair, this.point, theirs[0]);
      await this.#seen([this.point, this.kem.publicKey, this.nonce], theirs);
      const toI = ml_kem768.encapsulate(theirs[1]);
      await this.#derive(ml_kem768.decapsulate(ct, this.kem.secretKey), toI.sharedSecret, ct, toI.cipherText);
      return { t: "h4", c: b64url(toI.cipherText), m: b64url(this.macR) };
    }
    if (msg.t === "h4") {
      const ct = field(msg.c, KEM_CT), mac = field(msg.m, HASH);
      await this.#derive(this.toR.sharedSecret, ml_kem768.decapsulate(ct, this.kem.secretKey), this.toR.cipherText, ct);
      if (!same(mac, this.macR)) throw new Error("confirmação de chave não confere");
      this.#done();
      return { t: "h5", m: b64url(this.macI) };
    }
    if (!same(field(msg.m, HASH), this.macI)) throw new Error("confirmação de chave não confere");
    this.#done();
    return null;
  }

  async #agree(pair, own, point) {
    if (same(point, own)) throw new Error("chave refletida");
    const key = await subtle.importKey("raw", point, ECDH, false, []);   // refuses a point off the curve
    return new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: key }, pair.privateKey, 256));
  }

  async #seen(ofR, ofI) {
    this.transcript = await hash("crptochat p2p v4", ...this.context, this.commit, ...ofR, ...ofI);
    const bits = await hash("crptochat p2p v4 sas", this.transcript);
    this.nextSas = Array.from({ length: 6 }, (_, i) => {
      const at = i * 6, pair = (bits[at >> 3] << 8) | bits[(at >> 3) + 1];
      return (pair >> (10 - (at & 7))) & 63;
    });
  }

  // HKDF over `secrets` (wiped), bound to `salt`: returns a function that gives one key per label
  async #expand(salt, ...secrets) {
    const all = new Uint8Array(32 * secrets.length);
    secrets.forEach((s, i) => { all.set(s, 32 * i); s.fill(0); });
    const ikm = await subtle.importKey("raw", all, "HKDF", false, ["deriveBits"]);
    all.fill(0);
    return async (info) => new Uint8Array(await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt, info: enc.encode("crptochat p2p v4 " + info) }, ikm, 256));
  }

  async #chains(key) {
    const [fromI, fromR] = [new Chain(await key("chain I")), new Chain(await key("chain R"))];
    this.root = await key("root");
    this.sealed = 0;
    this.since = Date.now();
    return this.initiator ? [fromI, fromR] : [fromR, fromI];
  }

  async #derive(secretToR, secretToI, ctToR, ctToI) {
    const bound = await hash("crptochat p2p v4 keys", this.transcript, ctToR, ctToI);
    const key = await this.#expand(bound, this.shared, secretToR, secretToI);
    this.macI = await hmac(await hmacKey(await key("mac I")), bound);
    this.macR = await hmac(await hmacKey(await key("mac R")), bound);
    [this.tx, this.rx] = await this.#chains(key);
  }

  #done() {
    this.ready = true;
    this.sas = this.nextSas;
    this.kem.secretKey.fill(0);
    this.pair = this.kem = this.shared = this.toR = null;      // the private keys are of no use any more
  }

  // ------------------------------------------------ renewing the key
  //
  //   I -> R  k1  new P-256 and ML-KEM keys
  //   R -> I  k2  new P-256 key, ciphertext     R sends with the new key after this
  //   I -> R  k3                                I sends with the new key after this
  //
  // Each goes sealed like any message, so it is authenticated by the current key; the
  // channel keeps the order, so both ends change at the same frame. The new key mixes
  // the old root in: it is never weaker than the one before.

  get due() {
    return this.initiator && this.ready && !this.renewing &&
      (this.sealed >= RENEW_COUNT || Date.now() - this.since >= RENEW_MS);
  }

  // the first message of a renewal when one is due (I only), otherwise null
  async renewal() {
    if (!this.due) return null;
    this.renewing = true;
    await this.#keys();
    this.asked = true;                // a k2 from before this answers nothing
    return { t: "k1", e: b64url(this.point), k: b64url(this.kem.publicKey) };
  }

  // An opened message in. undefined: not about keys, it is for the page. Otherwise the
  // reply to seal and send, or null when there is none.
  async control(msg) {
    if (!msg || !["k1", "k2", "k3"].includes(msg.t)) return undefined;
    if (msg.t === (this.initiator ? "k2" : this.renewing ? "k3" : "k1") && (msg.t === "k1" || this.renewing) &&
        (msg.t !== "k2" || this.asked)) {
      if (msg.t === "k1") {
        const point = field(msg.e, POINT), kem = field(msg.k, KEM_PUB);
        await this.#keys();
        const { cipherText, sharedSecret } = ml_kem768.encapsulate(kem);
        const shared = await this.#agree(this.pair, this.point, point);
        const salt = await hash("crptochat p2p v4 renew", point, kem, this.point, cipherText);
        [this.nextTx, this.nextRx] = await this.#chains(await this.#expand(salt, this.root, shared, sharedSecret));
        const reply = { t: "k2", e: b64url(this.point), c: b64url(cipherText) };
        this.#wipe();
        this.renewing = true;
        return reply;
      }
      if (msg.t === "k2") {
        this.asked = false;
        const point = field(msg.e, POINT), ct = field(msg.c, KEM_CT);
        const shared = await this.#agree(this.pair, this.point, point);
        const salt = await hash("crptochat p2p v4 renew", this.point, this.kem.publicKey, point, ct);
        [this.nextTx, this.rx] = await this.#chains(await this.#expand(salt, this.root, shared, ml_kem768.decapsulate(ct, this.kem.secretKey)));
        this.#wipe();
        return { t: "k3" };
      }
      this.rx = this.nextRx;
      this.nextRx = null;
      this.renewing = false;
      return null;
    }
    throw new Error("troca de chave fora de ordem");
  }

  #wipe() {
    this.kem.secretKey.fill(0);
    this.pair = this.kem = null;
  }

  // The channel is ordered and reliable: both ends count messages, so a repeated,
  // missing or swapped one does not open. Callers seal and open one at a time.
  async seal(obj) {
    if (!this.ready) throw new Error("sessão não está pronta");
    const plain = enc.encode(JSON.stringify(obj));
    if (plain.length >= MAX_PLAIN) throw new Error("mensagem grande demais");
    const padded = new Uint8Array(Math.ceil((plain.length + 1) / PAD) * PAD);
    padded.set(plain); padded[plain.length] = 0x80;
    const [key, params] = await this.tx.next();
    this.sealed++;
    if (this.nextTx && (obj.t === "k2" || obj.t === "k3")) {     // the last one with the old key
      this.tx.raw.fill(0);
      this.tx = this.nextTx;
      this.nextTx = null;
      if (this.initiator) this.renewing = false;
    }
    return new Uint8Array(await subtle.encrypt(params, key, padded));
  }

  async open(frame) {
    if (!this.ready) throw new Error("sessão não está pronta");
    const [key, params] = await this.rx.next();
    this.sealed++;
    const padded = new Uint8Array(await subtle.decrypt(params, key, frame));
    let end = padded.length - 1;
    while (end >= 0 && padded[end] === 0) end--;
    if (padded[end] !== 0x80) throw new Error("mensagem inválida");
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(padded.subarray(0, end)));
  }
}

// 64 emoji easy to tell apart and to say out loud. The names are what two people
// read to each other. Changing the list or its order breaks the comparison between versions.
export const EMOJI = ("🐶cachorro 🐱gato 🦁leão 🐴cavalo 🦄unicórnio 🐷porco 🐘elefante 🐰coelho 🐼panda 🐔galinha 🐧pinguim 🐢tartaruga " +
  "🐟peixe 🐙polvo 🦋borboleta 🌷flor 🌳árvore 🌵cacto 🍄cogumelo 🌍planeta 🌙lua 🔥fogo 🍌banana 🍎maçã 🍓morango 🌽milho 🍕pizza " +
  "🎂bolo 🚀foguete 🤖robô 🎩cartola 👓óculos 🔧ferramenta 🎅papai_noel 👍joinha 🌂guarda-chuva ⌛ampulheta ⏰relógio 🎁presente " +
  "💡lâmpada 📕livro 🎈balão 📎clipe ✋mão 🔒cadeado 🔑chave 🔨martelo 📞telefone 🏁bandeira 🚂trem 🚲bicicleta 🐝abelha 🏆troféu " +
  "⚽bola 🎸guitarra 🎺trompete 🔔sino ⚓âncora 🎧fone 📷câmera 🐍cobra ⛄boneco_de_neve 🍇uva 🌈arco-íris").split(" ")
  .map((e) => { const [, icon, name] = e.match(/^(\P{L}+)(.+)$/u); return { icon, name: name.replace(/_/g, " ") }; });
