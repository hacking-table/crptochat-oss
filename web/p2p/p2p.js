// crptochat p2p: a conversation straight between browsers, with no chat server,
// for two people or a small group.
//
// The invite is a link whose fragment (#c=…, never sent to the site) carries the
// WebRTC offer of the inviter: its network candidates and the fingerprint of its
// DTLS certificate. The other person opens it and sends back an answer link (#r=…)
// the same way. With both, the browsers connect directly and talk over a WebRTC
// data channel, which is always encrypted (DTLS). Nothing goes through a server
// but, optionally, a STUN request that tells each browser its public address.
//
// A group grows one invite at a time: any member can invite one more person. The
// newcomer then connects straight to every other member (a full mesh); the offers
// and answers of those links are relayed by the member who introduced them, over
// links that already exist. Every message goes from its author straight to each
// member, so the group keeps working when the inviter leaves.
//
// Whoever can change an invite or an answer on the way, or relays the setup of a
// link, could put themselves in the middle (they would swap the certificate
// fingerprints). The safety code of each link, a hash of both fingerprints, shows
// that: both ends see the same digits only if nobody did.
//
// Everything that comes from another browser (invites, answers, relayed setup,
// messages) is untrusted: size-checked, parsed as JSON and only shown as text.

const $ = (id) => document.getElementById(id);
const VERSION = 2;
const MAX_LINK = 12000;          // characters of a packed invite/answer
const MAX_JSON = 32000;          // bytes once inflated
const MAX_SDP = 20000;
const MAX_TEXT = 4000;           // characters of one message
const MAX_FRAME = 24000;         // characters of one data channel message
const MAX_PEERS = 11;            // a group of 12
const MAX_KNOWN = 24;            // names kept in the member list (linked or announced)
const MAX_LINES = 2000;          // lines kept on screen
const LINK_TIMEOUT = 30000;      // a link that does not open by then is dropped (it frees its place)
const NICK_MAX = 20;
const STUN = [{ urls: "stun:stun.l.google.com:19302" }];
const CHANNEL = "crptochat-p2p";
const ID_RE = /^[A-Za-z0-9_-]{8,32}$/;

const remember = (k, v) => {
  try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch { /* private mode */ }
  return null;
};
const status = (text, kind = "") => { $("status").textContent = text; $("status").className = "hint " + kind; };
const show = (...ids) => {
  for (const id of ["start", "invite", "join", "reply", "handoff", "chat"]) $(id).hidden = !ids.includes(id);
};

// --------------------------------------------------------------- encoding

const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (text) => {
  const s = text.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(s + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
};
const randomId = () => b64url(crypto.getRandomValues(new Uint8Array(9)));

async function pack(obj) {
  const stream = new Blob([JSON.stringify(obj)]).stream().pipeThrough(new CompressionStream("deflate-raw"));
  return b64url(new Uint8Array(await new Response(stream).arrayBuffer()));
}

async function unpack(text) {
  if (typeof text !== "string" || !text || text.length > MAX_LINK || !/^[A-Za-z0-9_-]+$/.test(text)) {
    throw new Error("código inválido");
  }
  const reader = new Blob([unb64url(text)]).stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader();
  const parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_JSON) { reader.cancel(); throw new Error("código grande demais"); }
    parts.push(value);
  }
  const obj = JSON.parse(new TextDecoder().decode(await new Blob(parts).arrayBuffer()));
  if (!obj || obj.v !== VERSION || !validSdp(obj.sdp) || !ID_RE.test(obj.id) || !ID_RE.test(obj.from)) {
    throw new Error("código inválido (ou de outra versão da página)");
  }
  return { ...obj, nick: cleanNick(obj.nick) || "anônimo" };
}

// The DTLS certificate fingerprints an SDP announces. Browsers repeat the same
// one per media section; two different ones would let a tampered invite add a
// fingerprint the safety code covers while DTLS uses another, so they are refused.
const FINGERPRINT_RE = /^a=fingerprint:(\S+) ([0-9A-Fa-f:]+)\s*$/gm;
function sdpFingerprint(sdp) {
  const found = new Set([...sdp.matchAll(FINGERPRINT_RE)].map((m) => `${m[1]} ${m[2]}`.toUpperCase()));
  return found.size === 1 ? [...found][0] : null;
}

const validSdp = (sdp) => typeof sdp === "string" && sdp.length > 0 && sdp.length <= MAX_SDP && !!sdpFingerprint(sdp);

// Text from another browser: no control characters, no direction overrides or
// isolates (which can make a line read as something else), no invisible
// characters. Nicks lose line breaks and tabs too.
const INVISIBLE = /[\u007f-\u009f\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;
const cleanText = (value) => value.replace(/[\u0000-\u0008\u000b-\u001f]/g, "").replace(INVISIBLE, "");

function cleanNick(value) {
  return typeof value === "string"
    ? cleanText(value).replace(/[\t\n]/g, "").trim().slice(0, NICK_MAX)
    : "";
}

// what the person pasted: the whole link, or just the code after #r= / #c=
function codeFrom(text, key) {
  const value = text.trim();
  const at = value.indexOf(`#${key}=`);
  return at >= 0 ? value.slice(at + key.length + 2) : value;
}

const link = (key, code) => `${location.origin}${location.pathname}#${key}=${code}`;

// --------------------------------------------------------------- WebRTC

function iceServers() { return $("stun").checked ? STUN : []; }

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

// The safety code of a link: a hash of both DTLS certificate fingerprints, in a
// fixed order, so both ends compute the same digits only when each one talks to
// the other. Taken from the certificates DTLS actually used where the browser
// shows them (our own certificate, and the one the other end presented on the
// wire), not from what an SDP claims; otherwise from the SDPs, which validSdp
// already limited to a single fingerprint each.
const hexFp = (bytes) => "SHA-256 " + [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join(":").toUpperCase();

function localFingerprint(pc) {
  const cert = (pc.getConfiguration().certificates || [])[0];     // the one this link was made with
  const own = cert && cert.getFingerprints().find((f) => f.algorithm.toLowerCase() === "sha-256");
  return own ? `SHA-256 ${own.value.toUpperCase()}` : sdpFingerprint(pc.currentLocalDescription.sdp);
}

async function remoteFingerprint(pc) {
  const claimed = sdpFingerprint(pc.currentRemoteDescription.sdp);
  const transport = pc.sctp && pc.sctp.transport;
  const certs = transport && typeof transport.getRemoteCertificates === "function" ? transport.getRemoteCertificates() : [];
  if (!certs || !certs.length) return claimed;
  const real = hexFp(await crypto.subtle.digest("SHA-256", certs[0]));
  if (claimed && claimed.startsWith("SHA-256 ") && claimed !== real) throw new Error("certificado DTLS diferente do anunciado");
  return real;
}

async function safetyCode(pc) {
  const fps = [localFingerprint(pc), await remoteFingerprint(pc)];
  if (fps.some((f) => !f)) throw new Error("sem fingerprint DTLS");
  fps.sort();
  const data = new TextEncoder().encode("crptochat p2p v1\0" + fps.join("\n"));
  const hash = new DataView(await crypto.subtle.digest("SHA-256", data));
  const groups = [];
  for (let i = 0; i < 6; i++) groups.push(String(hash.getUint32(i * 4) % 100000).padStart(5, "0"));
  return groups.join(" ");
}

// ------------------------------------------------------------ the group

const me = { id: randomId(), nick: "" };
const links = new Map();      // member id -> { pc, dc, nick, code, open }: direct links
const known = new Map();      // member id -> nick: everyone heard of, linked or not
const invites = new Map();    // invite id -> { pc, dc }: invites waiting for an answer
let chatOpen = false;

let myCert = null;             // our DTLS certificate, the same on every link of this page

function newPeer() {
  return new RTCPeerConnection({ iceServers: iceServers(), ...(myCert ? { certificates: [myCert] } : {}) });
}

function line(cls, who, text) {
  const p = document.createElement("p");
  p.className = cls;
  if (who) { const w = document.createElement("span"); w.className = "who"; w.textContent = who + ": "; p.append(w); }
  p.append(document.createTextNode(text));
  $("log").append(p);
  while ($("log").childElementCount > MAX_LINES) $("log").firstElementChild.remove();
  $("log").scrollTop = $("log").scrollHeight;
}

function render() {
  const list = $("members");
  list.replaceChildren();
  for (const [id, nick] of known) {
    const li = document.createElement("li");
    const name = document.createElement("span");
    name.className = "nick"; name.textContent = nick;
    const info = document.createElement("span");
    const l = links.get(id);
    if (l && l.open) { info.className = "code"; info.textContent = ` · código ${l.code || "…"}`; }
    else { info.className = "off"; info.textContent = " · sem ligação direta"; }
    li.dataset.id = id;
    li.append(name, info);
    list.append(li);
  }
  const n = [...links.values()].filter((l) => l.open).length;
  $("peer").textContent = n ? `conectado direto com ${n} ${n === 1 ? "pessoa" : "pessoas"}, sem servidor` : "ninguém conectado";
  $("more").disabled = links.size >= MAX_PEERS;
}

function sendTo(l, msg) {
  if (l.dc && l.dc.readyState === "open") l.dc.send(JSON.stringify(msg));
}

function openLinks(except) {
  return [...links.entries()].filter(([id, l]) => l.open && id !== except);
}

// A direct link to member `id` (known from the invite, the answer or the relayed
// setup): its first message must say it is that member. `relayed`: set up through
// another member, so it has to open in a short time (no person in the loop).
function addLink(id, pc, dc, relayed = false) {
  const l = { pc, dc: null, nick: known.get(id) || "", code: "", open: false };
  links.set(id, l);
  const bind = (channel) => {
    l.dc = channel;
    channel.addEventListener("open", () => {
      sendTo(l, { t: "hi", id: me.id, nick: me.nick,
                  members: openLinks(id).map(([mid, m]) => ({ id: mid, nick: m.nick })) });
    });
    channel.addEventListener("message", (ev) => receive(id, l, ev.data));
    channel.addEventListener("close", () => drop(id, l));
  };
  if (dc) bind(dc); else pc.addEventListener("datachannel", (ev) => { if (!l.dc) bind(ev.channel); });
  // a member announced by someone else that never answers (or does not exist) must
  // not keep a place in the group: what does not open in time is dropped
  if (relayed) setTimeout(() => { if (!l.open) drop(id, l); }, LINK_TIMEOUT);
  pc.addEventListener("connectionstatechange", () => {
    if (pc.connectionState === "failed" || pc.connectionState === "closed") drop(id, l);
  });
  return l;
}

function drop(id, l) {
  if (links.get(id) !== l) return;
  links.delete(id);
  try { l.pc.close(); } catch { /* already */ }
  if (l.open) line("sys", "", `${l.nick || "alguém"} saiu da conversa`);
  else if (!chatOpen) {
    status("a conexão direta não passou (rede que bloqueia conexões entre aparelhos, ou o convite expirou). " +
           "Tente outra rede, ou crie um convite novo.", "err");
  }
  known.delete(id);
  if (chatOpen) render();
  if (chatOpen && !links.size) { line("sys", "", "a conversa terminou: não sobrou ninguém conectado"); $("text").disabled = true; }
}

async function receive(id, l, data) {
  if (typeof data !== "string" || data.length > MAX_FRAME) return;
  let msg;
  try { msg = JSON.parse(data); } catch { return; }
  if (!msg || typeof msg.t !== "string") return;
  if (msg.t === "hi" && !l.open) {
    if (msg.id !== id) { try { l.pc.close(); } catch { /* */ } drop(id, l); return; }   // not who it should be
    l.nick = cleanNick(msg.nick) || "anônimo";
    l.open = true;
    known.set(id, l.nick);
    try { l.code = await safetyCode(l.pc); } catch { l.code = "indisponível"; }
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
    await signal(id, l, msg);
  } else if (msg.t === "bye") {
    drop(id, l);
  }
}

// A member heard of through `via`. Of each pair, the one with the smaller id
// starts the link, so two members never both do (no crossed offers).
function meet(m, via) {
  if (!m || !ID_RE.test(m.id) || m.id === me.id) return;
  if (!links.has(m.id) && (known.has(m.id) || known.size < MAX_KNOWN)) {
    known.set(m.id, cleanNick(m.nick) || "anônimo");
    // announced but never linked (it should have started the link, or does not exist): forgotten
    setTimeout(() => { if (!links.get(m.id)?.open && known.delete(m.id) && chatOpen) render(); }, LINK_TIMEOUT);
  }
  if (links.has(m.id) || links.size >= MAX_PEERS || !(me.id < m.id)) return;
  startMesh(m.id, via).catch(() => {});
}

async function startMesh(target, via) {
  const pc = newPeer();
  addLink(target, pc, pc.createDataChannel("chat", { ordered: true }), true);
  await pc.setLocalDescription(await pc.createOffer());
  await gathered(pc);
  const relay = links.get(via);
  if (relay) sendTo(relay, { t: "sig", to: target, from: me.id, kind: "offer", sdp: pc.localDescription.sdp });
}

// Link setup relayed by a member both ends are linked to. A member only relays
// what the sender says about itself (from = the link it came on), and only to a
// member it is linked to.
async function signal(id, l, msg) {
  if (!ID_RE.test(msg.to) || !ID_RE.test(msg.from) || !validSdp(msg.sdp)) return;
  if (msg.to !== me.id) {
    const next = links.get(msg.to);
    if (msg.from === id && next && next.open) sendTo(next, { t: "sig", to: msg.to, from: id, kind: msg.kind, sdp: msg.sdp });
    return;
  }
  if (msg.kind === "offer") {
    if (links.has(msg.from) || links.size >= MAX_PEERS || !(msg.from < me.id)) return;
    const pc = newPeer();
    addLink(msg.from, pc, null, true);
    try {
      await pc.setRemoteDescription({ type: "offer", sdp: msg.sdp });
      await pc.setLocalDescription(await pc.createAnswer());
      await gathered(pc);
      sendTo(l, { t: "sig", to: msg.from, from: me.id, kind: "answer", sdp: pc.localDescription.sdp });
    } catch { drop(msg.from, links.get(msg.from)); }
  } else if (msg.kind === "answer") {
    const target = links.get(msg.from);
    if (target && !target.open && target.pc.signalingState === "have-local-offer") {
      try { await target.pc.setRemoteDescription({ type: "answer", sdp: msg.sdp }); } catch { drop(msg.from, target); }
    }
  }
}

function enterChat() {
  if (chatOpen) return;
  chatOpen = true;
  show("chat");
  status("");
  line("sys", "", "conversa aberta: cifrada entre os navegadores (DTLS), direto, sem servidor; nada é gravado");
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

// leaving: tell everyone now (a vanished browser is only noticed after ~30 s)
addEventListener("pagehide", () => {
  for (const [, l] of links) { sendTo(l, { t: "bye" }); try { l.pc.close(); } catch { /* */ } }
});

// ------------------------------------------------------------ copy / share

async function copy(text, button) {
  try { await navigator.clipboard.writeText(text); button.textContent = "copiado"; } catch { button.textContent = "selecione e copie"; }
  setTimeout(() => { button.textContent = "copiar"; }, 2500);
}

function shareButtons(copyBtn, shareBtn, title, url) {
  copyBtn.onclick = () => copy(url, copyBtn);
  if (navigator.share) { shareBtn.hidden = false; shareBtn.onclick = () => navigator.share({ title, url }).catch(() => {}); }
}

// ------------------------------------------------------------ invites

async function makeInvite() {
  if (links.size + invites.size >= MAX_PEERS) throw new Error("o grupo já está cheio (12 pessoas)");
  const id = randomId();
  const pc = newPeer();
  const dc = pc.createDataChannel("chat", { ordered: true });
  invites.set(id, { pc, dc });
  await pc.setLocalDescription(await pc.createOffer());
  await gathered(pc);
  return link("c", await pack({ v: VERSION, id, from: me.id, nick: me.nick, sdp: pc.localDescription.sdp }));
}

let answering = false;
async function acceptAnswer(code) {
  if (answering) return;
  answering = true;
  try {
    const answer = await unpack(codeFrom(code, "r"));
    const inv = invites.get(answer.id);
    if (!inv) throw new Error("essa resposta é de outro convite, ou ele já foi usado");
    if (answer.from === me.id || links.has(answer.from)) throw new Error("essa pessoa já está na conversa");
    invites.delete(answer.id);
    known.set(answer.from, answer.nick);
    addLink(answer.from, inv.pc, inv.dc);
    status("conectando…");
    await inv.pc.setRemoteDescription({ type: "answer", sdp: answer.sdp });
    $("more-panel").hidden = true;
    $("more-answer").value = "";
  } catch (err) {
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
    const url = await makeInvite();
    $("invite-link").value = url;
    shareButtons($("invite-copy"), $("invite-share"), "convite crptochat", url);
    show("invite");
    status("esperando a resposta…");
  } catch (err) {
    status("não deu para criar o convite: " + (err.message || err), "err");
    $("make").disabled = false;
  }
});
$("answer-go").addEventListener("click", () => acceptAnswer($("answer-in").value));

$("more").addEventListener("click", async () => {
  $("more").disabled = true;
  try {
    const url = await makeInvite();
    $("more-link").value = url;
    shareButtons($("more-copy"), $("more-share"), "convite crptochat", url);
    $("more-panel").hidden = false;
  } catch (err) {
    status("não deu para criar o convite: " + (err.message || err), "err");
  } finally {
    $("more").disabled = links.size >= MAX_PEERS;
  }
});
$("more-go").addEventListener("click", () => acceptAnswer($("more-answer").value));

async function acceptInvite(offer) {
  me.nick = cleanNick($("join-nick").value) || "anônimo";
  remember("p2p.nick", me.nick);
  $("join-go").disabled = true;
  status("preparando a resposta…");
  const pc = newPeer();
  known.set(offer.from, offer.nick);
  addLink(offer.from, pc, null);
  await pc.setRemoteDescription({ type: "offer", sdp: offer.sdp });
  await pc.setLocalDescription(await pc.createAnswer());
  await gathered(pc);
  const url = link("r", await pack({ v: VERSION, id: offer.id, from: me.id, nick: me.nick, sdp: pc.localDescription.sdp }));
  $("reply-link").value = url;
  shareButtons($("reply-copy"), $("reply-share"), "resposta crptochat", url);
  show("reply");
  status("esperando quem te convidou usar a resposta…");
}

// ---------------------------------------- an answer link opened in a tab

function handOff(code) {
  show("handoff");
  const title = $("handoff-title"), text = $("handoff-text");
  unpack(code).then((answer) => {
    bc.addEventListener("message", (ev) => {
      if (ev.data && ev.data.t === "ack" && ev.data.id === answer.id) {
        title.textContent = "resposta entregue";
        text.textContent = "A conversa abriu na aba do convite. Pode fechar esta aba.";
        text.className = "hint ok";
      }
    });
    bc.postMessage({ t: "answer", id: answer.id, code });
    setTimeout(() => {
      if (title.textContent === "resposta entregue") return;
      title.textContent = "a aba do convite não está aberta";
      text.textContent = "Este link de resposta só funciona no navegador que criou o convite, com aquela " +
        "página ainda aberta. Se ela foi fechada, o convite expirou: peça outro.";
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
  return ["RTCPeerConnection", "CompressionStream", "DecompressionStream", "BroadcastChannel"]
    .filter((k) => !(k in window)).concat(window.isSecureContext && crypto.subtle ? [] : ["contexto seguro (https)"]);
}

async function start() {
  // off unless chosen: with STUN the invite carries your public IP address
  $("stun").checked = remember("p2p.stun") === "1";
  $("stun").addEventListener("change", () => remember("p2p.stun", $("stun").checked ? "1" : "0"));
  $("nick").value = $("join-nick").value = remember("p2p.nick") || "";
  const lack = missing();
  if (lack.length) {
    status(`este navegador não tem ${lack.join(", ")}: atualize o navegador (Safari 16.4+, Chrome/Edge 80+, Firefox 113+).`, "err");
    return;
  }
  try {
    myCert = await RTCPeerConnection.generateCertificate({ name: "ECDSA", namedCurve: "P-256" });
  } catch { myCert = null; }                     // the browser makes one per link instead
  const params = new URLSearchParams(location.hash.slice(1));
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);   // not kept in the bar
  const invite = params.get("c"), answer = params.get("r");
  if (answer) { handOff(answer); return; }
  if (invite) {
    unpack(invite).then((offer) => {
      $("join-from").textContent = offer.nick;
      $("join-go").addEventListener("click", () => acceptInvite(offer).catch((err) => {
        status("não deu para aceitar o convite: " + (err.message || err), "err");
      }));
      show("join");
    }).catch((err) => { show("start"); status("convite inválido: " + (err.message || err), "err"); });
    return;
  }
  show("start");
}

start();
