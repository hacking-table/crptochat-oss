// crptochat p2p: a conversation straight between browsers, with no chat server,
// for two people or a small group. This file is the page and the group;
// signal.js is what the links carry, crypto.js the end-to-end layer.
//
// The invite is a link whose fragment (#c=…, never sent to the site) carries the
// network addresses of the inviter and the fingerprint of its DTLS certificate. The
// other person opens it and sends back an answer link (#r=…) the same way. With
// both, the browsers connect directly and talk over a WebRTC data channel.
//
// A group grows one invite at a time: any member can invite one more person. The
// newcomer then connects straight to every other member (a full mesh); the offers
// and answers of those links are relayed by the member who introduced them, over
// links that already exist. Every message goes from its author straight to each
// member, so the group keeps working when the inviter leaves.
//
// Whoever can change an invite and its answer on the way, or relays the setup of a
// link, could put themselves in the middle. The six emoji of each link show that:
// both ends see the same ones only if nobody did (crypto.js says why six are enough).
//
// Everything that comes from another browser (invites, answers, relayed setup,
// messages) is untrusted: size-checked, parsed strictly and only shown as text.

import { EMOJI, Session } from "./crypto.js";
import { MAX_CODE, decode, encode, isId, randomId, sdpFingerprint } from "./signal.js";
import { encode as qrEncode } from "./qr.js";
import { cleanNick, cleanText, uniqueNick } from "./text.js";

const $ = (id) => document.getElementById(id);
const MAX_TEXT = 4000;           // characters of one message
const MAX_FRAME = 24000;         // bytes (or characters) of one data channel message
const MAX_PEERS = 11;            // a group of 12
const MAX_KNOWN = 24;            // names kept in the member list (linked or announced)
const MAX_LINES = 2000;          // lines kept on screen
const LINK_TIMEOUT = 30000;      // a link that does not open by then is dropped (it frees its place)
const INVITE_MS = 60 * 60000;    // an unanswered invite stops working after this
const BURST = 120, REFILL = 10;  // messages a member may send at once, and per second after that
const STUN = [{ urls: "stun:stun.l.google.com:19302" }];
const CHANNEL = "crptochat-p2p";

const remember = (k, v) => {
  try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch { /* private mode */ }
  return null;
};
const status = (text, kind = "") => { $("status").textContent = text; $("status").className = "hint " + kind; };
const show = (...ids) => {
  for (const id of ["start", "invite", "join", "reply", "handoff", "chat"]) $(id).hidden = !ids.includes(id);
};
const el = (tag, cls, text = "") => { const e = document.createElement(tag); e.className = cls; e.textContent = text; return e; };
const clock = (when = new Date()) => when.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });

// ------------------------------------------------------- names and links

const nickFor = (value, id) => uniqueNick(value, [me.nick || "anônimo", ...[...known].filter(([other]) => other !== id).map(([, n]) => n)]);

// what the person pasted: the whole link (even inside a sentence), or just the code
function codeFrom(text) {
  const value = String(text).slice(0, 20000).trim();
  const m = /#[cr]=([A-Za-z0-9_-]+)/.exec(value);
  return m ? m[1] : value;
}

const link = (key, code) => `${location.origin}${location.pathname}#${key}=${code}`;

// --------------------------------------------------------------- WebRTC

const overInternet = () => $("net-wan").checked;

let myCert = null;             // our DTLS certificate, the same on every link of this page

function newPeer() {
  return new RTCPeerConnection({ iceServers: overInternet() ? STUN : [], ...(myCert ? { certificates: [myCert] } : {}) });
}

// All the candidates go in the invite (no trickle: there is no server to send
// late ones through). Gathering normally ends in well under a second; past the
// limit, what was found so far goes.
function gathered(pc, ms = 5000) {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise((done) => {
    const timer = setTimeout(done, ms);
    pc.addEventListener("icegatheringstatechange", () => {
      if (pc.iceGatheringState === "complete") { clearTimeout(timer); done(); }
    });
  });
}

// On a busy device the channel can open before the browser records the descriptions
// it was made from (seen under load): the fingerprints are read only after that.
function settled(pc) {
  const done = () => pc.signalingState === "stable" && pc.currentLocalDescription && pc.currentRemoteDescription;
  if (done()) return null;
  return new Promise((ok) => {
    pc.addEventListener("signalingstatechange", function check() {
      if (done()) { pc.removeEventListener("signalingstatechange", check); ok(); }
    });
  });
}

// The DTLS certificates of a link, for the emoji: the ones DTLS actually used where
// the browser shows them (our own, and the one the other end presented on the
// wire), otherwise the ones in the descriptions.
const hexFp = (bytes) => "SHA-256 " + [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join(":").toUpperCase();

function localFingerprint(pc) {
  const cert = (pc.getConfiguration().certificates || [])[0];     // the one this link was made with
  const own = cert && cert.getFingerprints && cert.getFingerprints().find((f) => f.algorithm.toLowerCase() === "sha-256");
  return own ? `SHA-256 ${own.value.toUpperCase()}` : sdpFingerprint(pc.currentLocalDescription.sdp);
}

async function remoteFingerprint(pc) {
  const claimed = sdpFingerprint(pc.currentRemoteDescription.sdp);
  const transport = pc.sctp && pc.sctp.transport;
  const certs = transport && typeof transport.getRemoteCertificates === "function" ? transport.getRemoteCertificates() : [];
  if (!certs || !certs.length) return claimed;
  const real = hexFp(await crypto.subtle.digest("SHA-256", certs[0]));
  if (claimed && claimed !== real) throw new Error("certificado DTLS diferente do anunciado");
  return real;
}

// ------------------------------------------------------------ the group

const me = { id: randomId(), nick: "" };
const links = new Map();      // member id -> direct link (see addLink)
const known = new Map();      // member id -> nick: everyone heard of, linked or not
const refused = new Set();    // member ids whose emoji did not match: never linked again
const invites = new Map();    // invite id -> { pc, dc, timer }: invites waiting for an answer
let chatOpen = false;
let unread = 0;

function line(cls, who, text) {
  const p = el("p", cls);
  p.append(el("time", "", clock() + " "));
  if (who) p.append(el("span", "who", who + ": "));
  p.append(document.createTextNode(text));
  const log = $("log"), atEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 60;
  log.append(p);
  while (log.childElementCount > MAX_LINES) log.firstElementChild.remove();
  if (atEnd || cls === "me") log.scrollTop = log.scrollHeight;     // reading older lines: stay there
  if (cls === "them" && document.hidden) document.title = `(${++unread}) crptochat p2p`;
}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) { unread = 0; document.title = "crptochat p2p"; }
});

function render() {
  const list = $("members");
  list.replaceChildren();
  let pending = 0;
  for (const [id, nick] of known) {
    const l = links.get(id), li = el("li", "");
    li.dataset.id = id;
    li.append(el("span", "nick", nick));
    if (!l || !l.open) li.append(el("span", "off", " sem ligação direta"));
    else if (l.pc.connectionState === "disconnected") li.append(el("span", "warn", " sem sinal, tentando de novo…"));
    else if (l.verified) li.append(el("span", "ok", " ✓ conferido"));
    else {
      pending++;
      const b = el("button", "ghost verify", id === checking ? "fechar" : "conferir");
      b.type = "button";
      b.addEventListener("click", () => { checking = id === checking ? null : id; render(); });
      li.append(el("span", "warn", " não conferido"), b);
    }
    list.append(li);
  }
  renderCheck();
  const n = openLinks().length;
  $("peer").textContent = n ? `conectado direto com ${n} ${n === 1 ? "pessoa" : "pessoas"}, sem servidor` : "ninguém conectado";
  $("unverified").hidden = !pending;
  $("more").disabled = links.size >= MAX_PEERS;
}

// ------------------------------------------------------- the emoji check

let checking = null;          // the member whose emoji are on screen

function renderCheck() {
  const l = links.get(checking);
  if (!l || !l.open || l.verified) checking = null;
  $("check").hidden = !checking;
  if (!checking) return;
  $("check-nick").textContent = l.nick;
  $("check-via").hidden = !l.via;
  $("check-via").textContent = l.via ? `Quem fez a ligação entre vocês foi ${l.via}. Conferir mostra que ${l.via} não ficou no meio.` : "";
  $("check-emoji").replaceChildren(...l.session.sas.map((i) => {
    const li = el("li", "");
    li.append(el("span", "icon", EMOJI[i].icon), el("span", "name", EMOJI[i].name));
    return li;
  }));
}

$("check-yes").addEventListener("click", () => {
  const l = links.get(checking);
  if (!l) return;
  l.verified = true;
  line("sys", "", `você conferiu ${l.nick}: ninguém está no meio desta ligação`);
  render();
});
$("check-no").addEventListener("click", () => {
  const id = checking, l = links.get(id);
  if (!l) return;
  refused.add(id);
  line("sys bad", "", `os emojis de ${l.nick} não bateram: alguém pode estar no meio. A ligação foi cortada. ` +
       "Não use o mesmo caminho para mandar outro convite.");
  sendBye(l);
  drop(id, l);
});

// ---------------------------------------------------------- links

const openLinks = (except) => [...links].filter(([id, l]) => l.open && id !== except);

// Encrypted, in order: each message waits for the one before it.
function sendTo(l, msg) {
  l.out = l.out.then(async () => {
    const frame = await l.session.seal(msg);
    if (l.dc.readyState === "open") l.dc.send(frame);
    const renew = await l.session.renewal();
    if (renew) l.dc.send(await l.session.seal(renew));
  }).catch(() => {});
}

// In the clear (inside DTLS): the page is closing and cannot wait for the cipher.
// Someone in the middle of DTLS could only do with it what they already can: cut the link.
function sendBye(l) { try { if (l.dc && l.dc.readyState === "open") l.dc.send('{"t":"bye"}'); } catch { /* closing */ } }

// A direct link to member `id` (known from the invite, the answer or the relayed
// setup). `dc`: ours, when this end made the offer (it then starts the handshake).
// `via`: the member who relayed the setup; no person is in that loop, so it has to
// open in a short time.
function addLink(id, pc, dc, via = "") {
  const l = { pc, dc: null, nick: known.get(id) || "", via, session: null, open: false, verified: false,
              out: Promise.resolve(), in: Promise.resolve(), waiting: 0, credit: BURST, at: performance.now() };
  links.set(id, l);
  const bind = (channel) => {
    l.dc = channel;
    channel.binaryType = "arraybuffer";
    l.in = new Promise((opened) => {
      if (channel.readyState === "open") opened(); else channel.addEventListener("open", opened, { once: true });
    }).then(async () => {
      setTimeout(() => { if (!l.open) drop(id, l); }, LINK_TIMEOUT);
      await settled(pc);
      l.session = new Session(!!dc, { mine: me.id, theirs: id }, { mine: localFingerprint(pc), theirs: await remoteFingerprint(pc) });
      if (dc) channel.send(JSON.stringify(await l.session.start()));
    }).catch((err) => fail(id, l, err));
    // one frame at a time, in the order they came: the cipher counts them
    channel.addEventListener("message", (ev) => {
      if (ev.data === '{"t":"bye"}') { l.in = l.in.then(() => drop(id, l)); return; }
      if (!allowed(l)) { fail(id, l, new Error("mensagens demais")); return; }
      l.in = l.in.then(() => (links.get(id) === l ? receive(id, l, ev.data) : null)).catch((err) => fail(id, l, err));
    });
    channel.addEventListener("close", () => { l.in = l.in.then(() => drop(id, l)); });
  };
  if (dc) bind(dc); else pc.addEventListener("datachannel", (ev) => { if (!l.dc) bind(ev.channel); });
  if (via) setTimeout(() => { if (!l.open) drop(id, l); }, LINK_TIMEOUT);
  pc.addEventListener("connectionstatechange", () => {
    if (pc.connectionState === "failed" || pc.connectionState === "closed") drop(id, l);
    else if (l.open) render();                    // the signal went or came back
  });
  return l;
}

// a member that floods is cut, before its messages cost any work
function allowed(l) {
  const now = performance.now();
  l.credit = Math.min(BURST, l.credit + (now - l.at) * REFILL / 1000);
  l.at = now;
  return --l.credit >= 0;
}

function fail(id, l, err) {
  if (links.get(id) !== l) return;
  const why = `ligação com ${l.nick || "alguém"} cortada por segurança: ${err.message || err}`;
  if (chatOpen) line("sys bad", "", why);
  drop(id, l);
  if (!chatOpen) status(why, "err");
}

function drop(id, l) {
  if (links.get(id) !== l) return;
  links.delete(id);
  try { l.pc.close(); } catch { /* already */ }
  known.delete(id);
  if (l.open) line("sys", "", `${l.nick} saiu da conversa`);
  else if (!chatOpen) {
    status("a conexão direta não passou. " + (overInternet()
      ? "Algumas redes (celular, empresa) bloqueiam conexões entre aparelhos: tente outra rede."
      : "Se vocês não estão na mesma rede, os dois precisam escolher “em outro lugar, pela internet”.") +
      " Depois crie um convite novo.", "err");
    $("make").disabled = $("join-go").disabled = false;
    show("start");
    placeNet("start");
  }
  if (!chatOpen) return;
  render();
  if (!links.size) { line("sys", "", "a conversa terminou: não sobrou ninguém conectado"); $("text").disabled = true; }
}

async function receive(id, l, data) {
  if ((typeof data === "string" ? data.length : data.byteLength) > MAX_FRAME) throw new Error("mensagem grande demais");
  if (!l.session.ready) {                         // only the handshake, before the keys
    if (typeof data !== "string") throw new Error("mensagem antes do handshake");
    const msg = JSON.parse(data);
    if (!msg || typeof msg !== "object") throw new Error("handshake inválido");
    const reply = await l.session.handshake(msg);
    if (reply) l.dc.send(JSON.stringify(reply));
    if (l.session.ready) {
      sendTo(l, { t: "hi", id: me.id, nick: me.nick, members: openLinks(id).map(([mid, m]) => ({ id: mid, nick: m.nick })) });
    }
    return;
  }
  if (typeof data === "string") throw new Error("mensagem sem cifra");
  const msg = await l.session.open(data);
  if (!msg || typeof msg.t !== "string") return;
  const reply = await l.session.control(msg);     // the page's cipher renewing its key
  if (reply !== undefined) { if (reply) sendTo(l, reply); return; }
  if (msg.t === "hi" && !l.open) {
    if (msg.id !== id) throw new Error("não é quem deveria ser");
    l.nick = nickFor(msg.nick, id);
    l.open = true;
    known.set(id, l.nick);
    enterChat();
    line("sys", "", `${l.nick} entrou na conversa`);
    // tell the others, and link up with the members this one already has
    for (const [, other] of openLinks(id)) sendTo(other, { t: "join", id, nick: l.nick });
    for (const m of Array.isArray(msg.members) ? msg.members.slice(0, MAX_PEERS) : []) meet(m, id);
    render();
  } else if (!l.open) {
    return;                                       // nothing before the hello
  } else if (msg.t === "m" && typeof msg.text === "string") {
    line("them", l.nick, cleanText(msg.text.slice(0, MAX_TEXT)));
  } else if (msg.t === "join") {
    meet(msg, id);
    render();
  } else if (msg.t === "sig") {
    signal(id, l, msg).catch(() => {});           // not awaited: gathering must not hold the messages back
  }
}

// A member heard of through `via`. Of each pair, the one with the smaller id
// starts the link, so two members never both do (no crossed offers).
function meet(m, via) {
  if (!m || !isId(m.id) || m.id === me.id || refused.has(m.id)) return;
  if (!links.has(m.id) && (known.has(m.id) || known.size < MAX_KNOWN)) {
    known.set(m.id, nickFor(m.nick, m.id));
    // announced but never linked (it should have started the link, or does not exist): forgotten
    setTimeout(() => { if (!links.get(m.id)?.open && known.delete(m.id) && chatOpen) render(); }, LINK_TIMEOUT);
  }
  if (links.has(m.id) || links.size >= MAX_PEERS || !(me.id < m.id)) return;
  startMesh(m.id, via).catch(() => {});
}

const describe = (kind, pc) => encode({ kind, id: me.id, from: me.id, sdp: pc.localDescription.sdp });

async function startMesh(target, via) {
  const relay = links.get(via);
  if (!relay) return;
  const pc = newPeer();
  addLink(target, pc, pc.createDataChannel("chat", { ordered: true }), relay.nick);
  await pc.setLocalDescription(await pc.createOffer());
  await gathered(pc);
  sendTo(relay, { t: "sig", to: target, from: me.id, code: await describe("offer", pc) });
}

// Link setup relayed by a member both ends are linked to. A member only relays
// what the sender says about itself (from = the link it came on), and only to a
// member it is linked to.
async function signal(id, l, msg) {
  if (!isId(msg.to) || !isId(msg.from) || typeof msg.code !== "string" || msg.code.length > MAX_CODE) return;
  if (msg.to !== me.id) {
    const next = links.get(msg.to);
    if (msg.from === id && next && next.open) sendTo(next, { t: "sig", to: msg.to, from: id, code: msg.code });
    return;
  }
  if (refused.has(msg.from)) return;
  const setup = await decode(msg.code);
  if (setup.from !== msg.from) return;
  if (setup.kind === "offer") {
    if (links.has(msg.from) || links.size >= MAX_PEERS || !(msg.from < me.id)) return;
    const pc = newPeer(), fresh = addLink(msg.from, pc, null, l.nick);
    try {
      await pc.setRemoteDescription({ type: "offer", sdp: setup.sdp });
      await pc.setLocalDescription(await pc.createAnswer());
      await gathered(pc);
      sendTo(l, { t: "sig", to: msg.from, from: me.id, code: await describe("answer", pc) });
    } catch { drop(msg.from, fresh); }
  } else {
    const target = links.get(msg.from);
    if (target && !target.open && target.pc.signalingState === "have-local-offer") {
      try { await target.pc.setRemoteDescription({ type: "answer", sdp: setup.sdp }); } catch { drop(msg.from, target); }
    }
  }
}

function enterChat() {
  if (chatOpen) return;
  chatOpen = true;
  show("chat");
  status("");
  line("sys", "", "conversa aberta: direto entre os navegadores, cifrada de ponta a ponta com chave pós-quântica; nada é gravado");
  $("text").focus();
}

$("send").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const text = cleanText($("text").value.slice(0, MAX_TEXT));
  if (!text.trim() || !openLinks().length) return;
  for (const [, l] of openLinks()) sendTo(l, { t: "m", text });
  line("me", me.nick || "você", text);
  $("text").value = "";
});

// ------------------------------------------------------ the screen stays on

// A phone that locks suspends the page, and the conversation (or the invite) dies
// with it. While there is one, ask for the screen to stay on; the browser may refuse.
let awake = null, asking = false;
async function keepAwake() {
  const want = !document.hidden && (links.size > 0 || invites.size > 0);
  if (!navigator.wakeLock || asking) return;
  asking = true;
  try {
    if (want && (!awake || awake.released)) awake = await navigator.wakeLock.request("screen");
    else if (!want && awake) { await awake.release(); awake = null; }
  } catch { /* low battery, or not allowed */ } finally { asking = false; }
}
setInterval(keepAwake, 2000);
document.addEventListener("visibilitychange", keepAwake);

// ---------------------------------------------------------- leaving

let leaving = false;
function leave() {
  for (const [, l] of links) { sendBye(l); try { l.pc.close(); } catch { /* */ } }
}
// tell everyone now (a vanished browser is only noticed after ~30 s)
addEventListener("pagehide", leave);
// closing the tab by accident would end the conversation, or void an invite already sent
addEventListener("beforeunload", (ev) => { if (!leaving && (links.size || invites.size)) ev.preventDefault(); });
$("quit").addEventListener("click", () => {
  leaving = true;
  leave();
  $("log").replaceChildren();
  $("text").value = "";
  location.reload();                              // the keys and the text go with the page
});

// ------------------------------------------------------ copy, share, QR

function drawQr(canvas, text) {
  const { size, data } = qrEncode(text, { ecc: "L", border: 4 });
  const scale = Math.max(3, Math.floor(600 / size));
  canvas.width = canvas.height = size * scale;
  const g = canvas.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, canvas.width, canvas.height);
  g.fillStyle = "#000";
  data.forEach((row, y) => row.forEach((on, x) => { if (on) g.fillRect(x * scale, y * scale, scale, scale); }));
}

// `prefix`: invite, reply or more: the three places a link is handed out
function offerLink(prefix, title, url) {
  $(prefix + "-link").value = url;
  const copyBtn = $(prefix + "-copy"), shareBtn = $(prefix + "-share");
  copyBtn.onclick = async () => {
    try { await navigator.clipboard.writeText(url); copyBtn.textContent = "copiado"; } catch { copyBtn.textContent = "selecione e copie"; $(prefix + "-link").select(); }
    setTimeout(() => { copyBtn.textContent = "copiar link"; }, 2500);
  };
  if (navigator.share) { shareBtn.hidden = false; shareBtn.onclick = () => navigator.share({ title, url }).catch(() => {}); }
  drawQr($(prefix + "-qr"), url);
}

// The answer box: "colar e conectar" reads the clipboard; pasting by hand connects too.
function answerBox(prefix) {
  const box = $(prefix + "-in");
  $(prefix + "-paste").addEventListener("click", async () => {
    try { box.value = await navigator.clipboard.readText(); } catch { status("o navegador não deixou ler a área de transferência: cole na caixa", "err"); box.focus(); return; }
    acceptAnswer(box.value);
  });
  box.addEventListener("paste", () => setTimeout(() => acceptAnswer(box.value)));
  $(prefix + "-go").addEventListener("click", () => acceptAnswer(box.value));
}

// ------------------------------------------------------------ invites

function forget(id) {
  const inv = invites.get(id);
  if (!inv) return null;
  clearTimeout(inv.timer);
  invites.delete(id);
  return inv;
}

async function makeInvite() {
  if (links.size + invites.size >= MAX_PEERS) throw new Error("o grupo já está cheio (12 pessoas)");
  const id = randomId(), pc = newPeer(), until = Date.now() + INVITE_MS;
  const dc = pc.createDataChannel("chat", { ordered: true });
  invites.set(id, { pc, dc, timer: setTimeout(() => {
    forget(id);
    pc.close();
    if (!chatOpen && !links.size) { show("start"); placeNet("start"); $("make").disabled = false; }
    status("um convite venceu sem resposta: crie outro", "err");
  }, INVITE_MS) });
  try {
    await pc.setLocalDescription(await pc.createOffer());
    await gathered(pc);
    const code = await encode({ kind: "offer", id, from: me.id, nick: me.nick, expires: Math.floor(until / 1000), sdp: pc.localDescription.sdp });
    return { id, url: link("c", code), until: clock(new Date(until)) };
  } catch (err) { forget(id); pc.close(); throw err; }
}

let answering = false;
async function acceptAnswer(text) {
  if (answering) return;
  answering = true;
  let made = null;
  try {
    const answer = await decode(codeFrom(text));
    if (answer.kind !== "answer") throw new Error("isso é um convite. Cole aqui o link que a outra pessoa mandou de volta");
    if (!invites.has(answer.id)) throw new Error("essa resposta é de outro convite, ou ele já foi usado");
    if (answer.from === me.id || links.has(answer.from)) throw new Error("essa pessoa já está na conversa");
    if (refused.has(answer.from)) throw new Error("os emojis dessa pessoa não bateram antes");
    const inv = forget(answer.id);
    known.set(answer.from, nickFor(answer.nick, answer.from));
    made = [answer.from, addLink(answer.from, inv.pc, inv.dc)];
    status("conectando…");
    await inv.pc.setRemoteDescription({ type: "answer", sdp: answer.sdp });
    $("more-panel").hidden = true;
    $("more-in").value = $("answer-in").value = "";
    if (chatOpen) status("");
  } catch (err) {
    if (made) drop(...made);                      // the browser refused it: the link must not keep its place
    status("resposta inválida: " + (err.message || err), "err");
  } finally {
    answering = false;
  }
}

// an answer link opened in another tab of this browser comes through here
const bc = "BroadcastChannel" in window ? new BroadcastChannel(CHANNEL) : null;
bc?.addEventListener("message", (ev) => {
  if (ev.data && ev.data.t === "answer" && typeof ev.data.id === "string" && invites.has(ev.data.id) &&
      typeof ev.data.code === "string") {
    bc.postMessage({ t: "ack", id: ev.data.id });
    acceptAnswer(ev.data.code);
  }
});

$("make").addEventListener("click", async () => {
  me.nick = cleanNick($("nick").value) || "anônimo";
  remember("p2p.nick", me.nick);
  $("make").disabled = true;
  status("preparando o convite…");
  try {
    const { url, until } = await makeInvite();
    offerLink("invite", "convite crptochat", url);
    $("invite-until").textContent = until;
    show("invite");
    status("esperando a resposta…");
  } catch (err) {
    status("não deu para criar o convite: " + (err.message || err), "err");
    $("make").disabled = false;
  }
});
answerBox("answer");

let moreId = null;             // the invite on screen in the chat; a new one voids it
$("more").addEventListener("click", async () => {
  $("more").disabled = true;
  try {
    const old = moreId && forget(moreId);
    if (old) old.pc.close();
    const { id, url, until } = await makeInvite();
    moreId = id;
    offerLink("more", "convite crptochat", url);
    $("more-until").textContent = until;
    $("more-panel").hidden = false;
  } catch (err) {
    status("não deu para criar o convite: " + (err.message || err), "err");
  } finally {
    $("more").disabled = links.size >= MAX_PEERS;
  }
});
answerBox("more");

// ---------------------------------------------------------- an invite received

let offered = null;            // the invite on screen, waiting for "aceitar"

// the network choice is one control, shown in the panel that needs it
function placeNet(where) { $(where + "-net").append($("net")); }

async function openInvite(text) {
  const offer = await decode(codeFrom(text));
  if (offer.kind !== "offer") throw new Error("isso é uma resposta, não um convite. Abra ou cole no navegador que criou o convite");
  offered = offer;
  $("join-from").textContent = cleanNick(offer.nick) || "anônimo";
  // never chosen for the person: it is their address that would go out
  $("join-wan").hidden = !offer.internet;
  $("join-late").hidden = !(offer.expires && offer.expires * 1000 < Date.now());
  placeNet("join");
  show("join");
  status("");
}

$("join-go").addEventListener("click", async () => {
  const offer = offered;
  me.nick = cleanNick($("join-nick").value) || "anônimo";
  remember("p2p.nick", me.nick);
  $("join-go").disabled = true;
  status("preparando a resposta…");
  try {
    const pc = newPeer();
    known.set(offer.from, nickFor(offer.nick, offer.from));
    addLink(offer.from, pc, null);
    await pc.setRemoteDescription({ type: "offer", sdp: offer.sdp });
    await pc.setLocalDescription(await pc.createAnswer());
    await gathered(pc);
    const code = await encode({ kind: "answer", id: offer.id, from: me.id, nick: me.nick, sdp: pc.localDescription.sdp });
    offerLink("reply", "resposta crptochat", link("r", code));
    show("reply");
    status("esperando quem te convidou usar a resposta…");
  } catch (err) {
    const l = links.get(offer.from);
    if (l) drop(offer.from, l);
    status("não deu para aceitar o convite: " + (err.message || err), "err");
  }
});

$("open-go").addEventListener("click", () => {
  openInvite($("open-in").value).catch((err) => status("convite inválido: " + (err.message || err), "err"));
});

// ---------------------------------------- an answer link opened in a tab

function handOff(code) {
  show("handoff");
  const title = $("handoff-title"), text = $("handoff-text");
  decode(code).then((answer) => {
    if (answer.kind !== "answer") throw new Error("isso é um convite, não uma resposta");
    let delivered = false;
    bc.addEventListener("message", (ev) => {
      if (ev.data && ev.data.t === "ack" && ev.data.id === answer.id) {
        delivered = true;
        title.textContent = "resposta entregue";
        text.textContent = "A conversa abriu na aba do convite. Pode fechar esta aba.";
        text.className = "hint ok";
      }
    });
    bc.postMessage({ t: "answer", id: answer.id, code });
    setTimeout(() => {
      if (delivered) return;
      title.textContent = "a aba do convite não está aberta";
      text.textContent = "Este link de resposta só funciona no navegador que criou o convite, com aquela " +
        "página ainda aberta. Se ela está aberta em outro navegador ou aplicativo, copie o link e cole lá. " +
        "Se foi fechada, o convite expirou: crie outro.";
      text.className = "hint err";
    }, 1500);
  }).catch((err) => {
    title.textContent = "link de resposta inválido";
    text.textContent = String(err.message || err);
    text.className = "hint err";
  });
}

// ------------------------------------------------------------------- start

function missing() {
  return ["RTCPeerConnection", "BroadcastChannel"].filter((k) => !(k in window))
    .concat(window.isSecureContext && crypto.subtle ? [] : ["contexto seguro (https)"]);
}

function takeHash() {
  const params = new URLSearchParams(location.hash.slice(1));
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);   // not kept in the bar
  return { invite: params.get("c"), answer: params.get("r") };
}

// a link pasted in the address bar of a page already open only changes the fragment
addEventListener("hashchange", () => {
  const { invite, answer } = takeHash();
  if (answer && invites.size) acceptAnswer(answer);
  else if (answer && !links.size) handOff(answer);
  else if (invite && !links.size && !invites.size) openInvite(invite).catch((err) => status("convite inválido: " + (err.message || err), "err"));
  else if (invite) status("esta aba já tem uma conversa ou um convite: abra o link em outra aba", "err");
});

async function start() {
  // inside another site's frame, that site could cover the buttons with its own
  if (window.top !== window.self) { status("esta página não funciona dentro de outro site: abra o endereço direto", "err"); return; }
  // off unless chosen: over the internet, the invite carries your public IP address
  $(remember("p2p.stun") === "1" ? "net-wan" : "net-lan").checked = true;
  for (const id of ["net-lan", "net-wan"]) $(id).addEventListener("change", () => remember("p2p.stun", overInternet() ? "1" : "0"));
  $("nick").value = $("join-nick").value = remember("p2p.nick") || "";
  const lack = missing();
  if (lack.length) {
    status(`este navegador não tem ${lack.join(", ")}: atualize o navegador.`, "err");
    return;
  }
  try {
    myCert = await RTCPeerConnection.generateCertificate({ name: "ECDSA", namedCurve: "P-256" });
  } catch { myCert = null; }                     // the browser makes one per link instead
  const { invite, answer } = takeHash();
  if (answer) { handOff(answer); return; }
  if (invite) {
    try { await openInvite(invite); return; } catch (err) { status("convite inválido: " + (err.message || err), "err"); }
  }
  placeNet("start");
  show("start");
}

start();
