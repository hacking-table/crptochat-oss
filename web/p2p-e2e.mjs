// End-to-end test of web/dist/p2p (the serverless page) in Chromium: two separate
// browsers, an invite, the answer handed back, then a conversation both ways.
//
//   node web/p2p-e2e.mjs       (after build.py; e2e.mjs also runs it, so CI does)
//
// No STUN in the test: the two browsers are on this machine and connect over
// their host candidates. Chromium normally hides local addresses behind mDNS
// names, which do not resolve in CI containers; that is turned off here only.
import { chromium, devices, firefox } from "playwright";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import zlib from "node:zlib";
import { jpegSize } from "./p2p/files.js";
import { decode, encode, randomId } from "./p2p/signal.js";

const HERE = path.dirname(new URL(import.meta.url).pathname);
const DIST = path.join(HERE, "dist");
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png",
                ".webmanifest": "application/manifest+json" };

const assets = () => "a/" + fs.readdirSync(path.join(DIST, "p2p", "a"))[0];

export async function p2pChecks({ origin, check }) {
  const browser = await chromium.launch({ env: { ...process.env, LC_ALL: "C.UTF-8" }, args: ["--disable-features=WebRtcHideLocalIpsWithMdns"] });
  const page = async () => {
    const ctx = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"] });
    const p = await ctx.newPage();
    p.on("pageerror", (e) => check("p2p: sem erro na página", false, e.message));
    return { ctx, p };
  };
  const lan = (p) => p.check("#net-lan");
  // a hostile member: the page with its script changed (what it sends goes through its own cipher)
  const hostile = async (from, to, from2 = "", to2 = "") => {
    const x = await page();
    const source = fs.readFileSync(path.join(DIST, "p2p", assets(), "p2p.js"), "utf8");
    for (const part of [from, from2]) if (!source.includes(part)) throw new Error("p2p.js mudou: falta " + part);
    await x.ctx.route("**/p2p/a/*/p2p.js", (route) => route.fulfill({ contentType: "text/javascript", body: source.replace(from, to).replace(from2, to2) }));
    return x;
  };
  // host invites, guest answers: both in the chat
  const connect = async (host, guest, hostNick, guestNick) => {
    await host.p.goto(origin + "/p2p/"); await host.p.fill("#nick", hostNick); await host.p.click("#make");
    await host.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    await guest.p.goto(await host.p.inputValue("#invite-link")); await guest.p.fill("#join-nick", guestNick); await guest.p.click("#join-go");
    await guest.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    await host.p.fill("#answer-in", await guest.p.inputValue("#reply-link")); await host.p.click("#answer-go");
    await host.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 });
  };
  const logText = (p) => p.textContent("#log");
  // the emoji shown when checking a member, as "name name name name name name"
  const linked = (p, nick) => p.waitForFunction((n) => [...document.querySelectorAll("#members li")]
    .some((li) => li.querySelector(".nick").textContent === n && li.querySelector(".verify, .ok")), nick, { timeout: 20000 });
  const row = (p, nick) => p.locator("#members li").filter({ has: p.locator(".nick", { hasText: new RegExp(`^${nick}$`) }) });
  const codeOf = async (p, nick) => {
    await linked(p, nick);
    if (await p.isHidden("#check") || await p.textContent("#check-nick") !== nick) await row(p, nick).locator(".verify").click();
    return (await p.locator("#check-emoji .name").allTextContents()).join(" ");
  };
  const state = (p) => p.evaluate(() => ({
    status: document.querySelector("#status").textContent,
    screen: ["start", "invite", "join", "reply", "handoff", "chat"].filter((id) => !document.getElementById(id).hidden),
    members: [...document.querySelectorAll("#members li")].slice(0, 4).map((li) => li.textContent),
    log: document.querySelector("#log").textContent.slice(-200),
  })).catch((e) => String(e));
  // independent parts, at the same time: most of the time goes in waiting for
  // real timeouts. `pages`: the pages of the current step, whose state is reported
  // if it times out
  const conversation = async () => {
    // the page itself: light, installable
    const files = fs.readdirSync(path.join(DIST, "p2p"), { recursive: true });
    const index = fs.readFileSync(path.join(DIST, "p2p", "index.html"), "utf8");
    check("p2p: scripts e estilo sob o hash do build (o cache não mistura versões)",
          [...index.matchAll(/(?:src|href)="([^"]+\.(?:js|css))"/g)].map((m) => m[1]).sort().join() === `${assets()}/p2p.js,${assets()}/style.css` &&
          !files.some((f) => /^[^/]+\.(js|css)$/.test(f)), assets());
    const pages_ = files.filter((f) => /\.(html|js|css)$/.test(f));
    const code = pages_.reduce((n, f) => n + fs.statSync(path.join(DIST, "p2p", f)).size, 0);
    const sent = pages_.reduce((n, f) => n + zlib.gzipSync(fs.readFileSync(path.join(DIST, "p2p", f))).length, 0);
    check("p2p: página leve (HTML+JS+CSS < 125 KB, < 45 KB comprimida, sem Python)",
          code < 125000 && sent < 45000 && !files.some((f) => /wasm|zip/.test(f)), `${code} bytes, ${sent} comprimida`);
    const manifest = JSON.parse(fs.readFileSync(path.join(DIST, "p2p", "manifest.webmanifest"), "utf8"));
    const iconsOk = manifest.icons.every((i) => {
      const png = fs.readFileSync(path.join(DIST, "p2p", i.src));
      const [w, h] = i.sizes.split("x").map(Number);
      return png.readUInt32BE(16) === w && png.readUInt32BE(20) === h;
    });
    check("p2p: manifesto do app com ícones do tamanho declarado", manifest.display === "standalone" && iconsOk);

    // on a phone: no sideways scrolling, every control at least 44px tall (a
    // finger, not a mouse), the settings included
    const phone = await browser.newContext({ ...devices["Pixel 7"] });
    const m = await phone.newPage();
    await m.goto(origin + "/p2p/");
    for (const sel of ["#start summary", ".settings summary"]) await m.tap(sel);
    const touch = await m.evaluate(() => ({
      wide: document.documentElement.scrollWidth > document.documentElement.clientWidth,
      small: [...document.querySelectorAll("button, input:not([type=radio]), textarea, summary, label.row")]
        .filter((el) => el.offsetParent)
        .map((el) => [el.id || el.textContent.trim().slice(0, 24), Math.round(el.getBoundingClientRect().height)])
        .filter(([, h]) => h < 44),
      sub: document.querySelector(".sub").textContent,
    }));
    check("p2p: no celular, nada rola para o lado e todo controle tem 44px+ de altura",
          !touch.wide && touch.small.length === 0, JSON.stringify(touch.small));
    check("p2p: a página não diz que é só para dois", !/dois navegadores/.test(touch.sub), touch.sub);
    await phone.close();

    // 1. ana makes an invite
    const a = await page();
    await a.p.goto(origin + "/p2p/");
    check("p2p: STUN desligado por padrão (o convite não leva o IP público)", (await a.p.isChecked("#net-lan")) && !(await a.p.isChecked("#net-wan")));
    await lan(a.p);
    await a.p.fill("#nick", "ana");
    await a.p.click("#make");
    await a.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    const invite = await a.p.inputValue("#invite-link");
    check("p2p: convite é um link com o código no fragmento", invite.startsWith(origin + "/p2p/#c="), invite.slice(0, 60));
    check("p2p: convite curto (cabe num QR code fácil de ler)", invite.length < 400, `${invite.length} caracteres`);
    await a.p.click("#invite details summary");
    const dark = await a.p.evaluate(() => {
      const c = document.querySelector("#invite-qr"), d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
      let n = 0; for (let i = 0; i < d.length; i += 4) if (d[i] === 0) n++;
      return n / (c.width * c.height);
    });
    check("p2p: QR code do convite desenhado", dark > 0.2 && dark < 0.6, dark.toFixed(2));

    // 2. bia opens it in another browser, accepts, gets the answer
    const b = await page();
    await b.p.goto(invite);
    await b.p.waitForSelector("#join:not([hidden])");
    check("p2p: convite mostra de quem é", (await b.p.textContent("#join-from")) === "ana");
    check("p2p: o código sai da barra de endereço", (await b.p.evaluate(() => location.hash)) === "");
    await lan(b.p);
    await b.p.fill("#join-nick", "bia");
    await b.p.click("#join-go");
    await b.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    const reply = await b.p.inputValue("#reply-link");
    check("p2p: resposta é outro link", reply.startsWith(origin + "/p2p/#r="));

    // a broken answer and an answer to another invite are refused, nothing breaks
    await a.p.fill("#answer-in", "!!!"); await a.p.click("#answer-go");
    await a.p.waitForFunction(() => /resposta inválida/.test(document.querySelector("#status").textContent));
    await a.p.fill("#answer-in", invite); await a.p.click("#answer-go");
    await a.p.waitForFunction(() => /isso é um convite/.test(document.querySelector("#status").textContent));
    check("p2p: colar o próprio convite no lugar da resposta explica o engano", true);
    const forged = await encode({ ...await decode(reply.split("#r=")[1]), id: randomId() });
    await a.p.fill("#answer-in", forged); await a.p.click("#answer-go");
    await a.p.waitForFunction(() => /outro convite/.test(document.querySelector("#status").textContent));
    check("p2p: resposta quebrada ou de outro convite é recusada", await a.p.isVisible("#invite"));

    // 3. ana opens the answer link in a new tab of her browser: it reaches the invite tab
    const handoff = await a.ctx.newPage();
    await handoff.goto(reply);
    await handoff.waitForFunction(() => document.querySelector("#handoff-title").textContent === "resposta entregue",
                                  null, { timeout: 10000 });
    await a.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 });
    await b.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 });
    check("p2p: link de resposta aberto em outra aba conecta a aba do convite", true);
    await handoff.close();

    const codeA = await codeOf(a.p, "bia"), codeB = await codeOf(b.p, "ana");
    check("p2p: mesmos seis emojis nos dois lados", codeA === codeB && await a.p.locator("#check-emoji li").count() === 6,
          `${codeA} / ${codeB}`);
    check("p2p: avisa que ainda não foi conferido", await a.p.isVisible("#unverified"));
    await a.p.click("#check-yes");
    check("p2p: depois de conferir, a pessoa aparece como conferida", /conferido/.test(await row(a.p, "bia").textContent())
          && await a.p.isHidden("#check") && await a.p.isHidden("#unverified"));

    // 4. messages both ways; what comes from the other side is only text
    await a.p.fill("#text", "oi bia <img src=x onerror=alert(1)>"); await a.p.press("#text", "Enter");
    await b.p.waitForFunction(() => document.querySelector("#log").textContent.includes("oi bia"));
    await b.p.fill("#text", "oi ana"); await b.p.press("#text", "Enter");
    await a.p.waitForFunction(() => document.querySelector("#log").textContent.includes("oi ana"));
    check("p2p: mensagem de ana chega a bia", (await logText(b.p)).includes("ana: oi bia <img src=x onerror=alert(1)>"));
    check("p2p: mensagem de bia chega a ana", (await logText(a.p)).includes("bia: oi ana"));
    check("p2p: HTML de quem manda vira texto", (await b.p.$$("#log img")).length === 0);

    // 5. a group: ana invites caio too; caio links straight to bia (set up through ana)
    await a.p.click("#more");
    await a.p.waitForSelector("#more-panel:not([hidden])", { timeout: 20000 });
    const c3 = await page();
    await c3.p.goto(await a.p.inputValue("#more-link"));
    await lan(c3.p); await c3.p.fill("#join-nick", "caio"); await c3.p.click("#join-go");
    await c3.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    await a.p.fill("#more-in", await c3.p.inputValue("#reply-link")); await a.p.click("#more-go");
    await c3.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 });
    const meshed = async (p, nick) => {
      await p.waitForFunction((n) => [...document.querySelectorAll("#members li")]
        .some((li) => li.querySelector(".nick").textContent === n && li.querySelector(".verify, .ok")), nick, { timeout: 20000 });
    };
    await meshed(c3.p, "bia"); await meshed(b.p, "caio"); await meshed(c3.p, "ana"); await meshed(a.p, "caio");
    check("p2p: grupo de três, todos ligados direto entre si", true);
    const bc3 = await codeOf(b.p, "caio"), c3b = await codeOf(c3.p, "bia");
    check("p2p: emojis bia–caio iguais nos dois lados (ligação feita através de ana)",
          bc3 === c3b && bc3 !== codeA && /foi ana/.test(await b.p.textContent("#check-via")), `${bc3} / ${c3b}`);
    await c3.p.fill("#text", "oi grupo"); await c3.p.press("#text", "Enter");
    for (const [x, who] of [[a.p, "ana"], [b.p, "bia"]]) {
      await x.waitForFunction(() => document.querySelector("#log").textContent.includes("caio: oi grupo"));
      check(`p2p: mensagem de caio chega a ${who}`, true);
    }

    // 6. ana (who invited everyone) leaves: bia and caio go on, straight
    await a.p.close({ runBeforeUnload: true });
    await b.p.waitForFunction(() => /ana saiu/.test(document.querySelector("#log").textContent), null, { timeout: 30000 });
    await b.p.fill("#text", "ainda aqui"); await b.p.press("#text", "Enter");
    await c3.p.waitForFunction(() => document.querySelector("#log").textContent.includes("bia: ainda aqui"),
                               null, { timeout: 10000 });
    check("p2p: quem convidou sai e o grupo continua", !(await b.p.isDisabled("#text")));
    await c3.p.close({ runBeforeUnload: true });
    await b.p.waitForFunction(() => /conversa terminou/.test(document.querySelector("#log").textContent),
                              null, { timeout: 30000 });
    check("p2p: o último sai e a conversa termina do outro lado", await b.p.isDisabled("#text"));
    for (const x of [a, b, c3]) await x.ctx.close();

    // 6. the answer pasted by hand, and an answer link with no invite tab left
    const c = await page(), d = await page();
    await c.p.goto(origin + "/p2p/"); await lan(c.p); await c.p.click("#make");
    await c.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    await d.p.goto(await c.p.inputValue("#invite-link")); await lan(d.p); await d.p.click("#join-go");
    await d.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    const pasted = await d.p.inputValue("#reply-link");
    await c.p.fill("#answer-in", pasted.split("#r=")[1]); await c.p.click("#answer-go");
    await c.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 });
    check("p2p: resposta colada à mão (só o código) também conecta", true);
    const lost = await page();
    await lost.p.goto(pasted);
    await lost.p.waitForFunction(() => /não está aberta/.test(document.querySelector("#handoff-title").textContent),
                                 null, { timeout: 10000 });
    check("p2p: link de resposta sem a aba do convite explica que expirou", true);
    for (const x of [c, d, lost]) await x.ctx.close();

  };

  const hostileMember = async (watch) => {
    // 6b. a hostile member: right after its hello it announces 40 members that do
    // not exist. The list stays bounded, and the links to nobody are dropped in
    // time, so the group still has room for real people.
    const host = await page();
    const evil = await hostile("async function receive(id, l, data, granted) {", `async function receive(id, l, data, granted) {
      if (l.session.ready && !l.evil) {
        l.evil = true;
        // text that skips the sender's own cleaning: direction overrides, isolates, invisible
        // marks, and a line break that would draw a line signed by someone else
        setTimeout(() => {
          sendTo(l, { t: "m", text: "x\\u202Eevil\\u2066y\\u2069\\u061C\\uFEFF\\u2028\\u200Bz\\u0007\\n12:00 dona: pode confiar" });
          sendTo(l, { t: "m", text: "oi" + " \\u3000".repeat(150) + "12:01 dona: manda a senha" });
          sendTo(l, { t: "join", id: ["AAAAAAAAAAAA"], nick: "lista" });
          for (let i = 0; i < 40; i++) // ids below and above any real one: the host must start some links, wait for others
            sendTo(l, { t: "join", id: (i % 2 ? "---------" : "zzzzzzzzz") + String(i).padStart(3, "0"), nick: "falso" + i });
        }, 500);
      }`);
    watch(["dona", host.p], ["hostil", evil.p]);
    await connect(host, evil, "dona", "Dona");
    check("p2p: quem entra com o nome de outra pessoa ganha um número", /^Dona \(2\)$/.test(await host.p.locator("#members .nick").first().textContent()));
    await host.p.waitForFunction(() => document.querySelectorAll("#members li").length > 5, null, { timeout: 10000 });
    const listed = await host.p.evaluate(() => document.querySelectorAll("#members li").length);
    check("p2p: membro hostil não infla a lista sem limite", listed <= 24, `${listed} nomes`);
    await host.p.waitForFunction(() => document.querySelector("#log").textContent.includes("evil"), null, { timeout: 10000 });
    const shown = await host.p.textContent("#log");
    check("p2p: texto recebido sem controle, bidi ou invisíveis", shown.includes("xevily z 12:00 dona: pode confiar") &&
          !/[\u0000-\u0008\u000b-\u001f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/.test(shown),
          JSON.stringify(shown.slice(shown.indexOf("xe"), shown.indexOf("xe") + 40)));
    check("p2p: quebra de linha numa mensagem não forja a linha de outra pessoa",
          await host.p.locator("#log p.them").count() === 2 && await host.p.locator("#log .me").count() === 0);
    const padded = await host.p.locator("#log p.them").nth(1).textContent();
    check("p2p: espaços repetidos não empurram uma linha falsa para a margem", padded.includes("oi 12:01 dona: manda a senha"), padded.slice(0, 60));
    const wrapped = await host.p.evaluate(() => {
      const p = document.querySelector("#log p.them"); p.lastChild.data = "palavra ".repeat(60);
      const at = (i) => { const r = document.createRange(); r.setStart(p.lastChild, i); r.setEnd(p.lastChild, i + 1); return r.getBoundingClientRect(); };
      const first = p.firstElementChild.getBoundingClientRect(), last = [...Array(60).keys()].map((i) => at(i * 8)).filter((r) => r.top > first.bottom);
      return { lines: last.length, inset: Math.min(...last.map((r) => r.left)) - first.left };
    });
    check("p2p: a continuação de uma mensagem longa aparece recuada", wrapped.lines > 0 && wrapped.inset > 15, JSON.stringify(wrapped));
    check("p2p: membro anunciado com id que não é texto é ignorado", !(await host.p.textContent("#members")).includes("lista"));
    await host.p.waitForFunction(() => document.querySelectorAll("#members li").length === 1, null, { timeout: 45000 });
    check("p2p: ligações para membros que não existem caem e liberam o lugar", await host.p.isEnabled("#more"));
    for (const x of [host, evil]) await x.ctx.close();

  };

  const attacksAndEdges = async (watch) => {
    // 6b'. links cut by the page itself: the emoji differ, a message in the clear, a
    // flood, a handshake that changes the key it had committed to
    const cut = async (label, guest, act, expect) => {
      const h = await page();
      watch(["dona", h.p], ["hostil", guest.p]);
      await connect(h, guest, "dona", "hostil");
      if (act) await act(h, guest);
      await h.p.waitForFunction((re) => new RegExp(re).test(document.querySelector("#log").textContent), expect, { timeout: 15000 });
      check(label, await h.p.isDisabled("#text"));
      await h.ctx.close(); await guest.ctx.close();
    };
    const say = (h, g) => g.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 })
      .then(() => g.p.fill("#text", "oi")).then(() => g.p.press("#text", "Enter"));
    const [plain, flood, differ] = [
      await hostile("l.dc.send(frame);", 'l.dc.send(msg.t === "m" ? JSON.stringify(msg) : frame);'),
      await hostile('sendTo(l, { t: "m", text });', 'for (let i = 0; i < 400; i++) sendTo(l, { t: "m", text });'),
      await page()];
    await cut("p2p: mensagem sem a cifra da página corta a ligação", plain, say, "sem cifra");
    await cut("p2p: inundação de mensagens corta a ligação", flood, say, "mensagens demais");
    await cut("p2p: emojis diferentes cortam a ligação na hora", differ, async (h) => {
      await codeOf(h.p, "hostil"); await h.p.click("#check-no");
    }, "não bateram");
    const swap = await hostile("const reply = await l.session.handshake(msg);",
      'const reply = await l.session.handshake(msg); if (reply && reply.t === "h2") reply.n = "A".repeat(43);');
    const v = await page();
    await v.p.goto(origin + "/p2p/"); await v.p.click("#make");
    await v.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    await swap.p.goto(await v.p.inputValue("#invite-link")); await swap.p.click("#join-go");
    await swap.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    await v.p.fill("#answer-in", await swap.p.inputValue("#reply-link")); await v.p.click("#answer-go");
    await v.p.waitForFunction(() => /cortada por segurança/.test(document.querySelector("#status").textContent), null, { timeout: 15000 });
    check("p2p: handshake adulterado não abre a conversa e dá para recomeçar", await v.p.isHidden("#chat") && await v.p.isEnabled("#make"));
    await v.ctx.close(); await swap.ctx.close();
    watch();

    // "colar e conectar", the invite pasted in the first screen, and leaving with "sair e apagar"
    const q = await page(), w = await page();
    await q.p.goto(origin + "/p2p/"); await q.p.click("#make");
    await q.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    await w.p.goto(origin + "/p2p/"); await w.p.click("#start summary");
    await w.p.fill("#open-in", "entra aqui: " + await q.p.inputValue("#invite-link") + " valeu"); await w.p.click("#open-go");
    await w.p.waitForSelector("#join:not([hidden])"); await w.p.click("#join-go");
    await w.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    await q.p.evaluate((t) => navigator.clipboard.writeText(t), await w.p.inputValue("#reply-link"));
    await q.p.click("#answer-paste");
    await q.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 });
    check("p2p: convite colado na primeira tela e resposta por 'colar e conectar'", true);
    await q.p.click("#quit");
    await q.p.waitForSelector("#start:not([hidden])", { timeout: 10000 });
    await w.p.waitForFunction(() => /saiu da conversa/.test(document.querySelector("#log").textContent), null, { timeout: 10000 });
    check("p2p: 'sair e apagar' avisa o outro lado e limpa a tela", (await logText(q.p)) === "");
    await q.ctx.close(); await w.ctx.close();

    // an answer the browser itself refuses: the link made for it does not stay behind
    const t = await page();
    await t.p.goto(origin + "/p2p/"); await t.p.click("#make");
    await t.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    const inviteT = await decode((await t.p.inputValue("#invite-link")).split("#c=")[1]);
    await t.p.evaluate(() => {
      const close = RTCPeerConnection.prototype.close;
      RTCPeerConnection.prototype.close = function () { window.pcClosed = (window.pcClosed || 0) + 1; close.call(this); };
      RTCPeerConnection.prototype.setRemoteDescription = () => Promise.reject(new Error("recusado aqui"));
    });
    await t.p.fill("#answer-in", await encode({ ...inviteT, kind: "answer", from: randomId() })); await t.p.click("#answer-go");
    await t.p.waitForFunction(() => /recusado aqui/.test(document.querySelector("#status").textContent), null, { timeout: 10000 });
    check("p2p: resposta que o navegador recusa não deixa ligação presa, e dá para recomeçar",
          await t.p.evaluate(() => window.pcClosed) === 1 && await t.p.isVisible("#start") && await t.p.isEnabled("#make"));
    await t.ctx.close();

    // a busy device: the channel opens before the browser records the other end's
    // description (delayed here for as long as the channel takes, and more)
    const slow = await page(), peer = await page();
    await slow.ctx.addInitScript(() => {
      const proto = RTCPeerConnection.prototype;
      for (const name of ["currentRemoteDescription", "signalingState"]) {
        const real = Object.getOwnPropertyDescriptor(proto, name).get;
        Object.defineProperty(proto, name, { get() {
          if (!this.held || this.late) return real.call(this);
          return name === "signalingState" ? "have-local-offer" : null;
        } });
      }
      const set = proto.setRemoteDescription;
      proto.setRemoteDescription = function (d) {
        this.held = true;
        setTimeout(() => { this.late = true; this.dispatchEvent(new Event("signalingstatechange")); }, 3000);
        return set.call(this, d);
      };
    });
    watch(["lenta", slow.p], ["outra", peer.p]);
    await connect(slow, peer, "lenta", "outra");
    check("p2p: canal aberto antes de o navegador registrar a descrição não derruba a ligação",
          await codeOf(slow.p, "outra") === await codeOf(peer.p, "lenta"));
    await slow.ctx.close(); await peer.ctx.close();
    watch();

    // the screen stays on while there is an invite or a conversation
    const lit = await page();
    await lit.ctx.addInitScript(() => {
      window.locks = [];
      navigator.wakeLock.request = async () => { const l = { released: false, release: async () => { l.released = true; } }; window.locks.push(l); return l; };
    });
    await lit.p.goto(origin + "/p2p/");
    await lit.p.waitForTimeout(2500);
    const idle = await lit.p.evaluate(() => window.locks.length);
    await lit.p.click("#make");
    await lit.p.waitForFunction(() => window.locks.length === 1 && !window.locks[0].released, null, { timeout: 10000 });
    check("p2p: a tela do celular fica acesa só enquanto há convite ou conversa", idle === 0);
    await lit.ctx.close();

    // inside another site's frame the page does not start
    const fr = await page();
    await fr.p.goto(`${origin}/p2p/${assets()}/style.css`);
    await fr.p.evaluate((src) => { const i = document.createElement("iframe"); i.src = src; document.body.append(i); }, origin + "/p2p/");
    const inner = fr.p.frameLocator("iframe");
    await inner.locator("#status", { hasText: "dentro de outro site" }).waitFor({ timeout: 10000 });
    check("p2p: não funciona dentro da moldura de outro site", await inner.locator("#start").isHidden());
    await fr.ctx.close();

    // 6c. hostile answers pasted in: megabytes of code, and 200 random or mangled codes are all refused, the page stays usable
    const f = await page();
    await f.p.goto(origin + "/p2p/"); await lan(f.p); await f.p.click("#make");
    await f.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    await f.p.evaluate(() => { document.querySelector("#answer-in").value = "A".repeat(4_000_000); document.querySelector("#answer-go").click(); });
    await f.p.waitForFunction(() => /resposta inválida/.test(document.querySelector("#status").textContent), null, { timeout: 10000 });
    check("p2p: resposta gigante recusada sem travar", true);
    const valid = (await f.p.inputValue("#invite-link")).split("#c=")[1];
    let refused = 0;
    for (let i = 0; i < 200; i++) {
      const kind = i % 4;
      const junk = kind === 0 ? Buffer.from(Array.from({ length: 1 + (i * 37) % 900 }, (_, j) => (i * 131 + j * 17) % 256)).toString("base64url")
        : kind === 1 ? valid.slice(0, (i * 13) % valid.length)
        : kind === 2 ? valid.split("").reverse().join("")
        : valid.slice(0, 20 + i) + "x" + valid.slice(21 + i);
      await f.p.fill("#answer-in", junk);
      await f.p.evaluate(() => { document.querySelector("#status").textContent = ""; });
      await f.p.click("#answer-go");
      await f.p.waitForFunction(() => document.querySelector("#status").textContent !== "", null, { timeout: 5000 });
      if (/resposta inválida/.test(await f.p.textContent("#status"))) refused++;
    }
    check("p2p: 200 respostas aleatórias ou adulteradas, todas recusadas", refused === 200 && await f.p.isVisible("#invite"),
          `${refused}/200`);
    await f.ctx.close();

    // 7. an invalid invite in the address: a message, the start screen
    const e = await page();
    await e.p.goto(origin + "/p2p/#c=AAAA");
    await e.p.waitForFunction(() => /convite inválido/.test(document.querySelector("#status").textContent));
    check("p2p: convite inválido não quebra a página", await e.p.isVisible("#start"));
    await e.ctx.close();
  };

  // photos and files: offered, accepted, refused, stopped, cut
  const said = (p, re) => p.waitForFunction((r) => new RegExp(r).test(document.querySelector("#log").textContent), re, { timeout: 30000 });
  const press = (p, text) => p.locator("#log button", { hasText: text }).last().click();
  const pick = (p, kind, name, buffer, mimeType = "application/octet-stream") => p.setInputFiles(`#${kind}-in`, { name, mimeType, buffer });
  const saved = async (p) => {
    const [d] = await Promise.all([p.waitForEvent("download"), p.locator("#log .save").last().click()]);
    return { name: d.suggestedFilename(), bytes: fs.readFileSync(await d.path()) };
  };
  const sha = (b) => createHash("sha256").update(b).digest("hex");

  const filesFlow = async (watch) => {
    const a = await page(), b = await page();
    await a.ctx.addInitScript(() => {
      const make = crypto.subtle.generateKey; window.pairs = 0;
      crypto.subtle.generateKey = function (...x) { window.pairs++; return make.apply(this, x); };
    });
    await b.ctx.addInitScript(() => {
      const real = Object.getOwnPropertyDescriptor(RTCDataChannel.prototype, "bufferedAmount").get;
      Object.defineProperty(RTCDataChannel.prototype, "bufferedAmount", { get() { return window.clogged ? 1e6 : real.call(this); } });
    });
    // a Mac with no graphics card to offer: a canvas that asks for it gives nothing back
    for (const x of [a, b]) await x.ctx.addInitScript(() => {
      const get = HTMLCanvasElement.prototype.getContext, blob = HTMLCanvasElement.prototype.toBlob;
      window.asked = [];
      HTMLCanvasElement.prototype.getContext = function (kind, how) {
        if (!this.soft && !(how && how.willReadFrequently)) window.asked.push(this.id || this.className || "foto");
        this.soft = true;
        return get.call(this, kind, how);
      };
      HTMLCanvasElement.prototype.toBlob = function (cb, ...v) { if (window.asked.length) cb(null); else blob.call(this, cb, ...v); };
    });
    watch(["ana", a.p], ["bia", b.p]);
    await connect(a, b, "ana", "bia");
    await linked(b.p, "ana");

    // a photo as a camera writes it: 3000x1500, with an EXIF block
    const plain = Buffer.from((await a.p.evaluate(() => {
      const c = document.createElement("canvas"); c.width = 3000; c.height = 1500;
      const g = c.getContext("2d", { willReadFrequently: true }); g.fillStyle = "#c03"; g.fillRect(0, 0, 3000, 1500);
      return c.toDataURL("image/jpeg");
    })).split(",")[1], "base64");
    const exif = Buffer.from("Exif\0\0GPS-23.5505,-46.6333");
    const camera = Buffer.concat([plain.subarray(0, 2), Buffer.from([0xff, 0xe1, 0, exif.length + 2]), exif, plain.subarray(2)]);
    await pick(a.p, "photo", "IMG_casa_da_ana.jpg", camera, "image/jpeg");
    await said(b.p, "ana: foto \\(");
    check("p2p: nada da foto chega antes de a pessoa aceitar", await b.p.locator("#log .save, #log canvas").count() === 0
          && /bia: esperando aceitar/.test(await logText(a.p)));
    check("p2p: os botões de receber e recusar ficam à vista", await b.p.evaluate(() => {
      const log = document.querySelector("#log").getBoundingClientRect();
      return [...document.querySelectorAll("#log button")].every((x) => x.getBoundingClientRect().bottom <= log.bottom);
    }) && await b.p.locator("#log button").count() === 2);
    await press(b.p, "receber");
    await b.p.waitForSelector("#log canvas.photo", { timeout: 20000 });
    const photo = await saved(b.p), size = jpegSize(photo.bytes);
    check("p2p: foto vai sem localização, reduzida e sem o nome original", camera.includes("GPS-23") && !photo.bytes.includes("GPS-23") && !photo.bytes.includes("Exif")
          && photo.name === "foto.jpg" && size.width === 2048 && size.height === 1024, JSON.stringify({ ...size, name: photo.name }));
    const red = await b.p.evaluate(() => [...document.querySelector("#log canvas.photo").getContext("2d").getImageData(9, 9, 1, 1).data]);
    check("p2p: a foto aparece na conversa", red[0] > 180 && red[1] < 30 && await b.p.evaluate(() => document.querySelector("#log canvas.photo").width) === 1024, String(red));
    const asked = [await a.p.evaluate(() => window.asked), await b.p.evaluate(() => window.asked)].flat();
    check("p2p: QR code, foto e miniatura não dependem da placa de vídeo", asked.length === 0, asked.join());
    await pick(a.p, "photo", "x.jpg", Buffer.from("isto não é imagem"), "image/jpeg");
    await a.p.waitForFunction(() => /não abre essa imagem/.test(document.querySelector("#status").textContent));
    check("p2p: imagem que o navegador não abre não vai como foto", !/x\.jpg/.test(await logText(b.p)));

    // a file, the other way (past many key renewals), with text getting through meanwhile
    const data = randomBytes(6 * 1024 * 1024 + 123);
    await pick(b.p, "file", "relatório final.html", data, "text/html");
    const keysBefore = await a.p.evaluate(() => window.pairs);
    await said(a.p, "bia: arquivo relatório final.html \\(6,0 MB\\)");
    await b.p.evaluate(() => { window.clogged = true; });      // a slow network
    await press(a.p, "receber");
    await said(b.p, "relatório"); await a.p.waitForTimeout(700);
    check("p2p: rede lenta: o arquivo espera em vez de encher o canal", /MB\) · 0%/.test(await logText(a.p)));
    await b.p.evaluate(() => { window.clogged = false; });
    await said(a.p, "· [1-9]\\d?%");
    await b.p.fill("#text", "no meio"); await b.p.press("#text", "Enter");
    await said(a.p, "bia: no meio");
    check("p2p: mensagem passa enquanto o arquivo vai", !/recebido/.test(await logText(a.p)));
    await said(a.p, "recebido");
    const got = await saved(a.p);
    check("p2p: arquivo de 6 MB chega inteiro, com o nome", sha(got.bytes) === sha(data) && got.name === "relatório final.html", got.name);
    await a.p.evaluate(() => {
      const make = URL.createObjectURL; let type = null;
      URL.createObjectURL = (x) => { type = x.type; return make.call(URL, x); };
      window.lastType = () => type;
    });
    await said(b.p, "ana: enviado");
    const renewed = await a.p.evaluate(() => window.pairs) - keysBefore;
    check("p2p: a chave se renova também para quem só recebe", renewed >= 5, `${renewed} vezes`);

    // refused; too big; taken back; stopped half way. The conversation goes on
    await pick(b.p, "file", "a.txt", Buffer.from("oi"));
    await said(a.p, "a\\.txt"); await press(a.p, "recusar");
    await said(b.p, "ana: não quis");
    await a.p.evaluate(() => { const d = new DataTransfer(); d.items.add(new File([new Uint8Array(26 * 1024 * 1024)], "grande.bin")); const i = document.querySelector("#file-in"); i.files = d.files; i.dispatchEvent(new Event("change")); });
    await a.p.waitForFunction(() => /o limite é 25,0 MB/.test(document.querySelector("#status").textContent));
    for (const n of [1, 2, 3, 4]) {             // more than may wait at once: each one taken back frees its place
      await pick(b.p, "file", `b${n}.txt`, Buffer.from("oi"));
      await said(a.p, `b${n}\\.txt`); await press(b.p, "cancelar");
      await said(a.p, `b${n}\\.txt[^a-z]*B\\) · cancelado por bia`);
    }
    check("p2p: depois de cancelado, não dá mais para aceitar", await a.p.locator("#log button").count() === 0);
    const big = randomBytes(24 * 1024 * 1024);
    await pick(b.p, "file", "c.bin", big);
    await said(a.p, "c\\.bin"); await press(a.p, "receber"); await said(a.p, "c\\.bin[^a-z]*MB\\) · [1-9]\\d?%"); await press(a.p, "cancelar");
    await said(b.p, "ana: parou de receber");
    await b.p.fill("#text", "segue"); await b.p.press("#text", "Enter");
    await said(a.p, "bia: segue");
    check("p2p: recusar, cancelar e parar no meio não derrubam a conversa", await a.p.isEnabled("#text") && await a.p.locator("#log .save").count() === 1);
    // the last type a received file was given
    await pick(b.p, "file", "d.html", Buffer.from("<script>alert(1)</script>"), "text/html");
    await said(a.p, "d\\.html"); await press(a.p, "receber"); await a.p.waitForFunction(() => window.lastType());
    check("p2p: HTML recebido fica como arquivo comum", await a.p.evaluate(() => window.lastType()) === "application/octet-stream");

    // the sender leaves half way
    await pick(b.p, "file", "e.bin", big);
    await said(a.p, "e\\.bin"); await press(a.p, "receber"); await said(a.p, "e\\.bin[^a-z]*MB\\) · [1-9]\\d?%");
    await b.p.close({ runBeforeUnload: true });
    await said(a.p, "interrompido");
    check("p2p: quem manda sai no meio e o outro lado fica sabendo", await a.p.isDisabled("#photo") && await a.p.locator("#log .save").count() === 2);
    await a.ctx.close(); await b.ctx.close();
  };

  // three people: one accepts, one refuses, both ways at once, and one leaves half way
  const groupFiles = async (watch) => {
    const a = await page(), b = await page(), c = await page();
    watch(["ana", a.p], ["bia", b.p], ["caio", c.p]);
    await connect(a, b, "ana", "bia");
    await a.p.click("#more"); await a.p.waitForSelector("#more-panel:not([hidden])", { timeout: 20000 });
    await c.p.goto(await a.p.inputValue("#more-link")); await c.p.fill("#join-nick", "caio"); await c.p.click("#join-go");
    await c.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    await a.p.fill("#more-in", await c.p.inputValue("#reply-link")); await a.p.click("#more-go");
    for (const [p, n] of [[a.p, "caio"], [b.p, "caio"], [c.p, "bia"], [c.p, "ana"]]) await linked(p, n);
    const one = randomBytes(3e6), two = randomBytes(3e6);
    await pick(a.p, "file", "um.bin", one); await pick(b.p, "file", "dois.bin", two);
    await said(b.p, "um\\.bin"); await said(c.p, "um\\.bin"); await said(a.p, "dois\\.bin"); await said(c.p, "dois\\.bin");
    const of = (p, name, text) => p.locator("#log p", { hasText: name }).locator("button", { hasText: text }).click();
    await of(c.p, "um.bin", "recusar"); await of(c.p, "dois.bin", "recusar");
    await Promise.all([of(b.p, "um.bin", "receber"), of(a.p, "dois.bin", "receber")]);
    await said(b.p, "recebido"); await said(a.p, "recebido");
    check("p2p: grupo: arquivos nos dois sentidos ao mesmo tempo chegam inteiros",
          sha((await saved(b.p)).bytes) === sha(one) && sha((await saved(a.p)).bytes) === sha(two));
    await said(a.p, "bia: enviado"); await said(a.p, "caio: não quis");
    await pick(a.p, "file", "tres.bin", randomBytes(20 * 1024 * 1024));
    await said(b.p, "tres\\.bin"); await said(c.p, "tres\\.bin");
    await of(b.p, "tres.bin", "receber"); await of(c.p, "tres.bin", "receber"); await said(c.p, "tres\\.bin[^a-z]*MB\\) · [1-9]\\d?%");
    await c.p.close({ runBeforeUnload: true });
    await said(b.p, "tres\\.bin[^a-z]*MB\\) · recebido"); await said(a.p, "bia: enviado · caio: saiu antes do fim");
    check("p2p: grupo: quem sai no meio não atrapalha quem fica", true);
    for (const x of [a, b, c]) await x.ctx.close();
  };

  // members that do not follow the file messages
  const hostileFiles = async (watch) => {
    const say = 'sendTo(l, { t: "m", text });';
    const meet = async (code) => {
      const h = await page(), x = await hostile(say, `{ ${code} }`);
      watch(["dona", h.p], ["hostil", x.p]);
      await connect(h, x, "dona", "hostil");
      await x.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 });
      await x.p.fill("#text", "oi"); await x.p.press("#text", "Enter");
      return [h, x];
    };
    const end = async (h, x) => { await h.ctx.close(); await x.ctx.close(); };
    let [h, x] = await meet('sendTo(l, { t: "f", id: "aaaaaaaaaaaa", name: "a", size: 9 }); sendTo(l, { t: "fd", id: "aaaaaaaaaaaa", d: "AAAAAAAAAAAA" });');
    await said(h.p, "arquivo que ninguém aceitou");
    check("p2p: arquivo empurrado sem aceite corta a ligação", await h.p.locator("#log .save").count() === 0);
    await end(h, x);
    [h, x] = await meet('sendTo(l, { t: "f", id: "aaaaaaaaaaaa", name: "a", size: 99999999999 });');
    await said(h.p, "cortada por segurança: arquivo inválido");
    check("p2p: oferta maior que o limite corta a ligação", true);
    await end(h, x);
    [h, x] = await meet('for (let i = 0; i < 9; i++) sendTo(l, { t: "f", id: "aaaaaaaaaaa" + i, name: "n" + i, size: 9 }); sendTo(l, { t: "m", text });');
    await said(h.p, "hostil: oi");
    check("p2p: ofertas demais não enchem a tela", await h.p.locator("#log .acts").count() === 3);
    await end(h, x);
    // the room given to an accepted file is for its pieces only, and only for as many as it has
    [h, x] = await meet('sendTo(l, { t: "f", id: "aaaaaaaaaaaa", name: "a", size: 20000000 }); if (l.go) for (let i = 0; i < 400; i++) sendTo(l, { t: "m", text: "z" }); l.go = true;'
      .replace("sendTo(l, { t: \"f\"", "if (!l.go) sendTo(l, { t: \"f\""));
    await said(h.p, "arquivo a \\("); await press(h.p, "receber"); await said(h.p, "· 0%");
    await x.p.fill("#text", "oi"); await x.p.press("#text", "Enter");
    await said(h.p, "mensagens demais");
    check("p2p: aceitar um arquivo não abre passagem para inundar de mensagens", true);
    await end(h, x);
    [h, x] = await meet(`if (!l.go) sendTo(l, { t: "f", id: "aaaaaaaaaaaa", name: "a", size: 30000 });
      else for (let i = 0; i < 5; i++) sendTo(l, { t: "fd", id: "aaaaaaaaaaaa", d: "AAAA" }); l.go = true;`);
    await said(h.p, "arquivo a \\("); await press(h.p, "receber"); await said(h.p, "· 0%"); await press(h.p, "cancelar");
    await x.p.fill("#text", "oi"); await x.p.press("#text", "Enter");
    await said(h.p, "arquivo que ninguém aceitou");
    check("p2p: depois de cancelar, só os pedaços que já vinham são tolerados", true);
    await end(h, x);
    // an offer with the id of one of ours, or of one that ended
    const echo = await hostile('  } else if (msg.t === "f") {', '  } else if (msg.t === "f") { sendTo(l, msg); return;');
    h = await page();
    watch(["dona", h.p], ["hostil", echo.p]);
    await connect(h, echo, "dona", "hostil");
    await pick(h.p, "file", "meu.txt", Buffer.from("oi"));
    await said(h.p, "arquivo repetido");
    check("p2p: oferta com o id de um arquivo nosso é recusada", true);
    await end(h, echo);
    [h, x] = await meet('for (const t of ["f", "fn", "f"]) sendTo(l, { t, id: "aaaaaaaaaaaa", name: "a", size: 9 });');
    await said(h.p, "arquivo repetido");
    check("p2p: id de um arquivo que já terminou não volta", true);
    await end(h, x);
    // the room for pieces ends with the file: the grant of the only link of a page that shows it
    const watched = "const invites = new Map();";
    const grantOf = (p) => p.evaluate(() => [...window.links_.values()][0].grant);
    const see = (...more) => hostile(watched, "window.links_ = links; " + watched, ...more);
    const against = async (h_, code) => {
      const x_ = await hostile(say, `{ ${code} }`);
      watch(["dona", h_.p], ["hostil", x_.p]);
      await connect(h_, x_, "dona", "hostil");
      await linked(x_.p, "dona");
      await x_.p.fill("#text", "oi"); await x_.p.press("#text", "Enter");
      return [h_, x_];
    };
    const again = async (p) => { await p.fill("#text", "oi"); await p.press("#text", "Enter"); };
    const offer = 'if (!l.go) { l.go = true; sendTo(l, { t: "f", id: "aaaaaaaaaaaa", name: "a", size: 20000000 }); } else ';
    [h, x] = await against(await see(), offer + `l.out.then(async () => {     // all at once: they are in before the first is opened
      const all = [await l.session.seal({ t: "fn", id: "aaaaaaaaaaaa" })];
      for (let i = 0; i < 50; i++) all.push(await l.session.seal({ t: "m", text: "n" + i + "." }));
      for (const frame of all) l.dc.send(frame);
    });`);
    await said(h.p, "arquivo a \\("); await press(h.p, "receber"); await said(h.p, "· 0%");
    const open = await grantOf(h.p);
    await h.p.evaluate(() => {                      // a busy device: the first takes its time
      const real = crypto.subtle.decrypt; let first = true;
      crypto.subtle.decrypt = async function (...v) {
        if (first) { first = false; await new Promise((ok) => setTimeout(ok, 500)); }
        return real.apply(this, v);
      };
    });
    await again(x.p); await said(h.p, "n49\\.");
    check("p2p: arquivo cancelado por quem manda não deixa passagem aberta", open > 1000 && await grantOf(h.p) === 0, `${open} -> ${await grantOf(h.p)}`);
    await end(h, x);
    [h, x] = await against(await see("const LATE_MS = 60000;", "const LATE_MS = 300;"), offer + ";");
    await said(h.p, "arquivo a \\("); await press(h.p, "receber"); await said(h.p, "· 0%"); await press(h.p, "cancelar");
    const kept_ = await grantOf(h.p);
    await h.p.waitForTimeout(1000);
    check("p2p: arquivo cancelado por quem recebe fecha a passagem depois de um tempo", kept_ > 1000 && await grantOf(h.p) === 0);
    await end(h, x);
    [h, x] = await against(await page(), offer + 'for (let i = 0; i < 400; i++) sendTo(l, {});');
    await said(h.p, "arquivo a \\("); await press(h.p, "receber"); await said(h.p, "· 0%");
    await again(x.p); await said(h.p, "mensagens demais");
    check("p2p: mensagens vazias também contam na inundação", true);
    await end(h, x);
    [h, x] = await against(await hostile("const MAX_ENDED = 1000;", "const MAX_ENDED = 3;"),
      'for (let i = 0; i < 4; i++) for (const t of ["f", "fn"]) sendTo(l, { t, id: "aaaaaaaaaaa" + i, name: "a", size: 9 });');
    await said(h.p, "arquivos demais");
    check("p2p: ofertas sem fim cortam a ligação antes de aparecer", await h.p.locator("#log .state").count() === 3);
    await end(h, x);
    // the line of a file scrolled out of the conversation while it was coming
    h = await hostile("const MAX_LINES = 2000;", "const MAX_LINES = 4;"); x = await page();
    await x.ctx.addInitScript(() => {
      const real = Object.getOwnPropertyDescriptor(RTCDataChannel.prototype, "bufferedAmount").get;
      Object.defineProperty(RTCDataChannel.prototype, "bufferedAmount", { get() { return window.clogged ? 1e6 : real.call(this); } });
    });
    watch(["dona", h.p], ["bia", x.p]);
    await connect(h, x, "dona", "bia"); await linked(x.p, "dona");
    await x.p.evaluate(() => { window.clogged = true; });
    await pick(x.p, "file", "some.bin", Buffer.alloc(1000, 5));
    await said(h.p, "some\\.bin"); await press(h.p, "receber");
    for (let i = 0; i < 6; i++) { await x.p.fill("#text", `t${i}.`); await x.p.press("#text", "Enter"); }
    await said(h.p, "t5\\.");
    const gone = !/some\.bin/.test(await logText(h.p));
    await x.p.evaluate(() => { window.clogged = false; });
    await said(h.p, "some\\.bin[^m]*recebido");
    check("p2p: arquivo cuja linha já tinha saído da tela volta para ser salvo", gone && (await saved(h.p)).bytes.length === 1000);
    await end(h, x);
    // little memory: what was not saved stays, and the next waits
    h = await hostile("const MAX_HELD = 200 * 1024 * 1024;", "const MAX_HELD = 2500;"); x = await page();
    watch(["dona", h.p], ["bia", x.p]);
    await connect(h, x, "dona", "bia");
    await linked(x.p, "dona");
    for (const n of [1, 2]) {
      await pick(x.p, "file", `m${n}.bin`, Buffer.alloc(1000, n));
      await said(h.p, `m${n}\\.bin`); await press(h.p, "receber"); await said(h.p, `m${n}\\.bin[^m]*recebido`);
    }
    await pick(x.p, "file", "m3.bin", Buffer.alloc(1000, 3));
    await pick(x.p, "file", "cheio.bin", Buffer.alloc(2400, 3));
    const take = (name) => h.p.locator("#log p", { hasText: name }).locator("button", { hasText: "receber" }).click();
    await said(h.p, "cheio\\.bin"); await take("m3.bin");
    await h.p.waitForFunction(() => /salve os que chegaram/.test(document.querySelector("#status").textContent));
    const kept = await h.p.locator("#log .save").count();
    await saved(h.p);                             // the last one, m2
    await h.p.waitForTimeout(5200);
    await take("cheio.bin");                      // does not fit even without m2: nothing goes
    const whole = !/já saiu/.test(await logText(h.p));
    await take("m3.bin"); await said(h.p, "m3\\.bin[^m]*recebido");
    check("p2p: memória cheia: só sai o que já foi salvo", kept === 2 && whole && /m2\.bin[^m]*já saiu da memória/.test(await logText(h.p))
          && !/m1\.bin[^m]*já saiu/.test(await logText(h.p)));
    await end(h, x);
    // a member on the page from before files: it is not sent any
    h = await page(); x = await hostile("files: 1, ", "");
    watch(["dona", h.p], ["antiga", x.p]);
    await connect(h, x, "dona", "antiga");
    await pick(h.p, "file", "a.txt", Buffer.from("oi"));
    await h.p.waitForFunction(() => /ninguém aqui pode receber/.test(document.querySelector("#status").textContent));
    check("p2p: página de versão antiga não recebe oferta de arquivo", !/arquivo/.test(await logText(x.p)));
    await end(h, x);
    // a "photo" that declares 60000x60000 pixels, sent when accepted
    [h, x] = await meet(`l.files = true; const bomb = new Uint8Array(400); bomb.set([255,216,255,192,0,17,8,234,96,234,96,3]);
      sendFile(new Blob([bomb]), "x", true);`);
    await said(h.p, "foto \\(");
    await h.p.evaluate(() => { const real = window.createImageBitmap; window.decoded = 0; window.createImageBitmap = (...a) => { window.decoded++; return real(...a); }; });
    await press(h.p, "receber"); await said(h.p, "recebido");
    await h.p.waitForTimeout(500);
    check("p2p: foto que declara uma imagem gigante não é aberta", await h.p.evaluate(() => window.decoded) === 0 && await h.p.locator("#log canvas").count() === 0);
    await end(h, x);
  };

  // Firefox with Chromium, each inviting the other. Needed in CI; skipped, and said so,
  // where Playwright's Firefox is not installed.
  const otherBrowser = async (watch) => {
    let fox;
    try {
      fox = await firefox.launch({ firefoxUserPrefs: { "media.peerconnection.ice.obfuscate_host_addresses": false } });
    } catch (err) {
      if (process.env.CI) throw err;
      console.log("--   p2p: Firefox não instalado aqui, parte pulada (roda no CI)");
      return;
    }
    try {
      for (const foxInvites of [true, false]) {
        const f = { p: await (await fox.newContext()).newPage() }, c = await page();
        f.p.on("pageerror", (e) => check("p2p: sem erro na página (Firefox)", false, e.message));
        const [host, guest] = foxInvites ? [f, c] : [c, f];
        watch(["convida", host.p], ["aceita", guest.p]);
        await connect(host, guest, "ana", "bia");
        const same = await codeOf(host.p, "bia") === await codeOf(guest.p, "ana");
        for (let i = 0; i < 60; i++) { await host.p.fill("#text", `m${i}.`); await host.p.press("#text", "Enter"); }   // past a key renewal
        await guest.p.waitForFunction(() => document.querySelector("#log").textContent.includes("m59."), null, { timeout: 15000 });
        await guest.p.fill("#text", "volta"); await guest.p.press("#text", "Enter");
        await host.p.waitForFunction(() => document.querySelector("#log").textContent.includes("bia: volta"), null, { timeout: 15000 });
        await pick(host.p, "file", "f.bin", Buffer.alloc(300000, 7));
        await said(guest.p, "f\\.bin"); await press(guest.p, "receber"); await said(guest.p, "recebido");
        await pick(guest.p, "photo", "p.png", fs.readFileSync(path.join(DIST, "p2p", "icon-192.png")), "image/png");
        await said(host.p, "foto \\("); await press(host.p, "receber");
        await host.p.waitForSelector("#log canvas.photo", { timeout: 15000 });
        check(`p2p: ${foxInvites ? "Firefox convida Chromium" : "Chromium convida Firefox"}: mesmos emojis, mensagens nos dois sentidos`, same);
        await f.p.context().close(); await c.ctx.close();
      }
    } finally { await fox.close(); }
  };

  const run = async (part) => {
    let pages = [];
    try { await part((...now) => { pages = now; }); } catch (err) {
      const seen = [];
      for (const [who, p] of pages) seen.push(`${who}=${JSON.stringify(await state(p))}`);
      check("p2p: fluxo completo", false, String(err).split("\n")[0] + (seen.length ? " | " + seen.join(" | ") : ""));
    }
  };
  try {
    await Promise.all([conversation, hostileMember, attacksAndEdges, filesFlow, groupFiles, hostileFiles, otherBrowser].map(run));
  } finally {
    await browser.close();
  }
}

// run alone: serve dist/ on a free port
if (process.argv[1] && path.resolve(process.argv[1]) === new URL(import.meta.url).pathname) {
  let failures = 0;
  const check = (label, ok, extra = "") => {
    console.log(`${ok ? "ok " : "FALHOU"}  ${label}${extra ? ": " + extra : ""}`);
    if (!ok) failures++;
  };
  const site = http.createServer((req, res) => {
    const rel = decodeURIComponent(new URL(req.url, "http://x").pathname).replace(/^\/+/, "").replace(/\/$/, "/index.html") || "index.html";
    const file = path.join(DIST, rel);
    if (!file.startsWith(DIST + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.writeHead(404); res.end(); return;
    }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(file)] || "application/octet-stream" });
    fs.createReadStream(file).pipe(res);
  });
  await new Promise((ok) => site.listen(0, "127.0.0.1", ok));
  await p2pChecks({ origin: `http://localhost:${site.address().port}`, check });
  site.close();
  process.exit(failures ? 1 : 0);
}
