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
//   R -> I  h2  R's P-256 key, nonce
//   I -> R  h3  I's P-256 key, ML-KEM-768 key, nonce   opens the commitment
//   R -> I  h4  ML-KEM ciphertext, MAC
//   I -> R  h5  MAC
//
// The emoji are a hash of both P-256 keys, I's ML-KEM key, both nonces, both ids
// and the DTLS certificates each end sees. Someone in the middle must pick their
// keys towards both ends before learning the nonces that decide the emoji (that is
// what the commitment is for), so they cannot search for a match offline: they get
// one try in 2^36 per connection, and a miss shows. The ML-KEM ciphertext is left
// out of the emoji on purpose: whoever sends it has already seen everything else
// and could search with it. The MACs bind it instead.
//
// What this does not do: the emoji check authenticates; without it, the first
// contact is only as good as the way the links travelled. Authentication is
// classical (P-256); the post-quantum part protects confidentiality.

import { ml_kem768 } from "./kem.js";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const ECDH = { name: "ECDH", namedCurve: "P-256" };
const POINT = 65, NONCE = 32, KEM_PUB = 1184, KEM_CT = 1088, HASH = 32;
const PAD = 256;                      // every message is padded to a multiple of this
const MAX_PLAIN = 64 * 1024;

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
    return [key, { name: "AES-GCM", iv: count, additionalData: enc.encode("crptochat p2p v3 msg"), tagLength: 128 }];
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
    this.pair = await subtle.generateKey(ECDH, false, ["deriveBits"]);
    this.point = new Uint8Array(await subtle.exportKey("raw", this.pair.publicKey));
  }

  // the first message (I only)
  async start() {
    if (!this.initiator || this.step !== 0) throw new Error("handshake inválido");
    this.step = 1;
    await this.#keys();
    this.kem = ml_kem768.keygen();
    this.commit = await hash("crptochat p2p v3 commit", this.point, this.kem.publicKey, this.nonce);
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
      return { t: "h2", e: b64url(this.point), n: b64url(this.nonce) };
    }
    if (msg.t === "h2") {
      const point = field(msg.e, POINT), nonce = field(msg.n, NONCE);
      this.shared = await this.#agree(point);
      await this.#seen(point, nonce, this.point, this.kem.publicKey, this.nonce);
      return { t: "h3", e: b64url(this.point), k: b64url(this.kem.publicKey), n: b64url(this.nonce) };
    }
    if (msg.t === "h3") {
      const point = field(msg.e, POINT), kem = field(msg.k, KEM_PUB), nonce = field(msg.n, NONCE);
      if (!same(this.commit, await hash("crptochat p2p v3 commit", point, kem, nonce))) throw new Error("compromisso não confere");
      this.shared = await this.#agree(point);
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(kem);
      await this.#seen(this.point, this.nonce, point, kem, nonce);
      await this.#derive(sharedSecret, cipherText);
      return { t: "h4", k: b64url(cipherText), m: b64url(this.macR) };
    }
    if (msg.t === "h4") {
      const ct = field(msg.k, KEM_CT), mac = field(msg.m, HASH);
      await this.#derive(ml_kem768.decapsulate(ct, this.kem.secretKey), ct);
      this.kem.secretKey.fill(0);
      if (!same(mac, this.macR)) throw new Error("confirmação de chave não confere");
      this.#done();
      return { t: "h5", m: b64url(this.macI) };
    }
    if (!same(field(msg.m, HASH), this.macI)) throw new Error("confirmação de chave não confere");
    this.#done();
    return null;
  }

  async #agree(point) {
    if (same(point, this.point)) throw new Error("chave refletida");
    const key = await subtle.importKey("raw", point, ECDH, false, []);   // refuses a point off the curve
    return new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: key }, this.pair.privateKey, 256));
  }

  async #seen(pointR, nonceR, pointI, kemI, nonceI) {
    this.transcript = await hash("crptochat p2p v3", ...this.context, this.commit, pointR, nonceR, pointI, kemI, nonceI);
    const bits = await hash("crptochat p2p v3 sas", this.transcript);
    this.nextSas = Array.from({ length: 6 }, (_, i) => {
      const at = i * 6, pair = (bits[at >> 3] << 8) | bits[(at >> 3) + 1];
      return (pair >> (10 - (at & 7))) & 63;
    });
  }

  async #derive(kemSecret, ct) {
    const bound = await hash("crptochat p2p v3 keys", this.transcript, ct);
    const secret = new Uint8Array(64);
    secret.set(this.shared); secret.set(kemSecret, 32);
    const ikm = await subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
    secret.fill(0); this.shared.fill(0); kemSecret.fill(0);
    const key = async (info) => new Uint8Array(await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: bound, info: enc.encode("crptochat p2p v3 " + info) }, ikm, 256));
    this.macI = await hmac(await hmacKey(await key("mac I")), bound);
    this.macR = await hmac(await hmacKey(await key("mac R")), bound);
    const [fromI, fromR] = [new Chain(await key("chain I")), new Chain(await key("chain R"))];
    [this.tx, this.rx] = this.initiator ? [fromI, fromR] : [fromR, fromI];
  }

  #done() {
    this.ready = true;
    this.sas = this.nextSas;
    this.pair = this.kem = this.shared = null;      // the private keys are of no use any more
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
    return new Uint8Array(await subtle.encrypt(params, key, padded));
  }

  async open(frame) {
    if (!this.ready) throw new Error("sessão não está pronta");
    const [key, params] = await this.rx.next();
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
