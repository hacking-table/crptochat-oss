// What an invite or an answer carries, and how it becomes an SDP.
//
// The SDP a browser writes never leaves the page. Only the few values the other
// end needs go out, in a small binary form, and the receiving page writes its own
// SDP from a fixed template around them. So nothing a stranger sends reaches the
// browser's SDP parser: an unexpected attribute, a second fingerprint or a media
// section has nowhere to be. It also makes the link short enough for a QR code.
//
//   version(1) kind(1) id(9) from(9) expires(4) fingerprint(32)
//   ufrag, pwd, nick (length byte + bytes each)
//   candidate count(1), each: type+family(1) address(4 or 16) port(2)
//   check(4): start of the SHA-256 of all before it (a cut or mistyped link, not security)

import { b64url, unb64url } from "./crypto.js";

export const VERSION = 4;
export const MAX_CODE = 1200;             // characters
export const MAX_CANDIDATES = 12;
export const isId = (v) => typeof v === "string" && /^[A-Za-z0-9_-]{12}$/.test(v);   // a RegExp alone takes ["…"] too
const ICE = /^[A-Za-z0-9+/]+$/;
const KIND = { offer: 1, answer: 2 };
const V4 = 0, V6 = 1, MDNS = 2, REFLEXIVE = 4;     // the type+family byte
const utf8 = new TextDecoder("utf-8", { fatal: true });

export const randomId = () => b64url(crypto.getRandomValues(new Uint8Array(9)));

function parseV4(text) {
  const parts = text.split(".");
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) < 256) ? parts.map(Number) : null;
}

function parseV6(text) {
  if (!/^[0-9a-fA-F:]+$/.test(text)) return null;
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const [head, tail] = halves.map((h) => (h ? h.split(":") : []));
  const zeros = tail ? 8 - head.length - tail.length : 0;
  if (tail && zeros < 1) return null;
  const words = [...head, ...Array(zeros).fill("0"), ...(tail || [])];
  if (words.length !== 8 || !words.every((w) => /^[0-9a-fA-F]{1,4}$/.test(w))) return null;
  return words.flatMap((w) => { const n = parseInt(w, 16); return [n >> 8, n & 255]; });
}

const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

// Browsers hide local addresses behind a random name, <uuid>.local
function parseMdns(text) {
  const m = /^([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})\.local$/i.exec(text);
  return m ? m.slice(1).join("").match(/../g).map((h) => parseInt(h, 16)) : null;
}

// Addresses no honest browser announces: an invite must not point this browser at
// itself or at a whole network.
function reachable(family, a) {
  if (family === V4) return a[0] !== 0 && a[0] !== 127 && a[0] < 224;
  if (family === V6) {
    const mapped = a.slice(0, 10).every((b) => b === 0) && a[10] === 255 && a[11] === 255;
    return a[0] !== 255 && !mapped && !a.slice(0, 15).every((b) => b === 0);
  }
  return true;
}

// The DTLS fingerprint an SDP announces, only when there is exactly one.
export function sdpFingerprint(sdp) {
  const found = new Set([...sdp.matchAll(/^a=fingerprint:(\S+) ([0-9A-Fa-f:]+)\s*$/gm)].map((m) => `${m[1]} ${m[2]}`.toUpperCase()));
  return found.size === 1 ? [...found][0] : null;
}

function candidates(sdp) {
  const out = [];
  for (const m of sdp.matchAll(/^a=candidate:\S+ 1 udp \d+ (\S+) (\d+) typ (host|srflx)\b/gim)) {
    const port = Number(m[2]), extra = m[3] === "srflx" ? REFLEXIVE : 0;
    for (const [family, parse] of [[V4, parseV4], [V6, parseV6], [MDNS, parseMdns]]) {
      const address = parse(m[1]);
      if (address && port > 0 && port < 65536 && reachable(family, address)) out.push([family | extra, address, port]);
    }
  }
  // the public address first: with many interfaces, it must not be the one left out
  return out.sort((a, b) => (b[0] & REFLEXIVE) - (a[0] & REFLEXIVE)).slice(0, MAX_CANDIDATES);
}

async function check(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)).slice(0, 4);
}

// { kind, id, from, nick, expires (seconds), sdp: this browser's own } -> code
export async function encode({ kind, id, from, nick = "", expires = 0, sdp }) {
  const one = (re) => (re.exec(sdp) || [])[1] || "";
  const print = sdpFingerprint(sdp);
  if (!print || !print.startsWith("SHA-256 ")) throw new Error("o navegador não deu um certificado SHA-256");
  const bytes = [VERSION, KIND[kind], ...unb64url(id), ...unb64url(from),
                 expires >>> 24, (expires >>> 16) & 255, (expires >>> 8) & 255, expires & 255,
                 ...print.slice(8).split(":").map((h) => parseInt(h, 16))];
  for (const text of [one(/^a=ice-ufrag:(\S+)/m), one(/^a=ice-pwd:(\S+)/m), nick]) {
    const raw = new TextEncoder().encode(text);
    if (raw.length > 255) throw new Error("campo grande demais");
    bytes.push(raw.length, ...raw);
  }
  const list = candidates(sdp);
  bytes.push(list.length);
  for (const [type, address, port] of list) bytes.push(type, ...address, port >> 8, port & 255);
  const body = Uint8Array.from(bytes);
  return b64url(Uint8Array.of(...body, ...await check(body)));
}

function template({ kind, ufrag, pwd, fingerprint, list }) {
  const lines = ["v=0", "o=- 1 1 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0"];
  list.forEach(({ type, address, port }, i) => {
    const mapped = type & REFLEXIVE, v6 = (type & 3) === V6;
    const priority = ((mapped ? 100 : 126) * 2 ** 24) + ((65535 - i) * 256) + 255;
    lines.push(`a=candidate:${i + 1} 1 udp ${priority} ${address} ${port} typ ` +
               (mapped ? `srflx raddr ${v6 ? "::" : "0.0.0.0"} rport 0` : "host"));
  });
  lines.push(`a=ice-ufrag:${ufrag}`, `a=ice-pwd:${pwd}`, `a=fingerprint:sha-256 ${fingerprint}`,
    `a=setup:${kind === "offer" ? "actpass" : "active"}`, "a=mid:0", "a=sctp-port:5000", "a=max-message-size:262144");
  return lines.join("\r\n") + "\r\n";
}

// code -> { kind, id, from, nick (raw: clean it before showing), expires, internet, sdp }.
// Strict: anything out of place, missing or left over is refused.
export async function decode(code) {
  const bad = (why) => new Error(why);
  if (typeof code !== "string" || code.length > MAX_CODE || !/^[A-Za-z0-9_-]+$/.test(code)) throw bad("o código está incompleto ou não é do crptochat");
  let bytes;
  try { bytes = unb64url(code); } catch { throw bad("o código está incompleto"); }
  if (bytes.length < 80) throw bad("o código está incompleto");
  if (bytes[0] !== VERSION) throw bad("o código é de outra versão da página: os dois devem recarregar a página e recomeçar");
  const body = bytes.slice(0, -4), sum = bytes.slice(-4);
  if ((await check(body)).some((b, i) => b !== sum[i])) throw bad("o código foi cortado ou alterado: copie de novo, inteiro");
  let at = 1;
  const take = (n) => {
    if (at + n > body.length) throw bad("código inválido");
    at += n;
    return body.slice(at - n, at);
  };
  const text = () => { try { return utf8.decode(take(take(1)[0])); } catch { throw bad("código inválido"); } };
  const kind = { 1: "offer", 2: "answer" }[take(1)[0]];
  const id = b64url(take(9)), from = b64url(take(9));
  const expires = new DataView(take(4).buffer).getUint32(0);
  const fingerprint = hex(take(32)).toUpperCase().match(/../g).join(":");
  const ufrag = text(), pwd = text(), nick = text();
  const list = [], count = take(1)[0];
  if (!kind || !ICE.test(ufrag) || ufrag.length < 4 || !ICE.test(pwd) || pwd.length < 22 || count > MAX_CANDIDATES) throw bad("código inválido");
  for (let i = 0; i < count; i++) {
    const type = take(1)[0], family = type & 3;
    if (type > (V6 | REFLEXIVE) || family === 3) throw bad("código inválido");
    const raw = [...take(family === V4 ? 4 : 16)], [hi, lo] = take(2), port = hi * 256 + lo;
    if (!port || !reachable(family, raw)) throw bad("código inválido");
    const h = hex(raw);
    list.push({ type, port, address: family === V4 ? raw.join(".") : family === V6 ? h.match(/.{4}/g).join(":")
      : [h.slice(0, 8), h.slice(8, 12), h.slice(12, 16), h.slice(16, 20), h.slice(20)].join("-") + ".local" });
  }
  if (at !== body.length) throw bad("código inválido");
  return { kind, id, from, nick, expires, internet: list.some((c) => c.type & REFLEXIVE),
           sdp: template({ kind, ufrag, pwd, fingerprint, list }) };
}
