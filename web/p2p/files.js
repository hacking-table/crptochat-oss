// Photos and files over a link: what does not touch the page. p2p.js has the rest.
//
//   sender -> receiver  f   id, name, size, photo     an offer: nothing else is sent yet
//   receiver -> sender  fy  id                        accepted: only now the bytes may come
//   sender -> receiver  fd  id, d                     one piece, in order
//   either way          fn  id                        refused, or stopped half way
//
// Each goes sealed like any message, so the pieces are encrypted, authenticated, in
// order and counted: what arrives whole is what was sent.

import { unb64url } from "./crypto.js";
import { isId } from "./signal.js";
import { cleanText } from "./text.js";

export const MAX_FILE = 25 * 1024 * 1024;   // it is all in memory, on phones too
export const PIECE = 12000;                 // bytes in one message (16000 as text; p2p.js refuses over 24000)
export const MAX_SIDE = 2048;               // pixels of a photo, each way
const NAME_MAX = 60;

// A name to show and to save under: no folders, nothing hidden, and the end always
// in sight, because it says what the file is ("foto.jpg      .exe").
export function fileName(value) {
  if (typeof value !== "string" || value.length > 1000) return "arquivo";
  const name = [...cleanText(value).replace(/[\\/:*?"<>|]/g, "_").replace(/^[.\s]+|[.\s]+$/g, "")];
  return (name.length > NAME_MAX ? [...name.slice(0, NAME_MAX - 21), "…", ...name.slice(-20)] : name).join("") || "arquivo";
}

export const sizeText = (n) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${Math.round(n / 1024)} KB`
  : `${(n / 1024 / 1024).toFixed(1).replace(".", ",")} MB`);

// an offer that came in, or an error: a page like this one never sends a bad one
export function readOffer(msg) {
  if (!isId(msg.id) || !Number.isInteger(msg.size) || msg.size < 1 || msg.size > MAX_FILE) throw new Error("arquivo inválido");
  const photo = msg.photo === true;
  return { id: msg.id, name: photo ? "foto.jpg" : fileName(msg.name), size: msg.size, photo };
}

// how many messages the bytes take, with room for the key renewals on the way
export const framesFor = (size) => { const n = Math.ceil(size / PIECE); return n + 2 * Math.ceil(n / 50) + 8; };

// The pieces of an accepted file. Every one has exactly the size it must have.
export class Pieces {
  constructor(size) { this.size = size; this.got = 0; this.parts = []; }
  get left() { return Math.ceil((this.size - this.got) / PIECE); }
  // true when it was the last one
  add(text) {
    const want = Math.min(PIECE, this.size - this.got);
    if (typeof text !== "string" || text.length > 2 * PIECE) throw new Error("arquivo inválido");
    const bytes = unb64url(text);
    if (want < 1 || bytes.length !== want) throw new Error("arquivo inválido");
    this.parts.push(bytes);
    this.got += want;
    return this.got === this.size;
  }
}

// Width and height a JPEG declares, or null. Read before the browser decodes it: a
// small file can declare an image that takes gigabytes of memory. Only the markers a
// photo has before its size, each with a length, are followed: over any other one, the
// browser and this function could go on from different places and read different sizes.
const BEFORE_SIZE = (kind) => kind === 0xc4 || kind === 0xdb || kind === 0xdd || (kind >= 0xe0 && kind <= 0xef) || kind === 0xfe;
export function jpegSize(bytes) {
  if (bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
  let at = 2;
  while (at + 9 <= bytes.length && bytes[at] === 0xff) {
    const kind = bytes[at + 1], length = (bytes[at + 2] << 8) | bytes[at + 3];
    if (kind >= 0xc0 && kind <= 0xc2) {           // baseline, extended, progressive: what browsers open
      if (length < 11 || at + 2 + length > bytes.length) return null;
      return { height: (bytes[at + 5] << 8) | bytes[at + 6], width: (bytes[at + 7] << 8) | bytes[at + 8] };
    }
    if (!BEFORE_SIZE(kind) || length < 2) return null;
    at += 2 + length;
  }
  return null;
}
export const fitsScreen = (size) => !!size && [size.width, size.height].every((n) => n >= 1 && n <= MAX_SIDE);
