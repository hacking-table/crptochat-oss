// End-to-end test of web/dist/p2p (the serverless page) in Chromium: two separate
// browsers, an invite, the answer handed back, then a conversation both ways.
//
//   node web/p2p-e2e.mjs       (after build.py; e2e.mjs also runs it, so CI does)
//
// No STUN in the test: the two browsers are on this machine and connect over
// their host candidates. Chromium normally hides local addresses behind mDNS
// names, which do not resolve in CI containers; that is turned off here only.
import { chromium, devices } from "playwright";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import zlib from "node:zlib";

const HERE = path.dirname(new URL(import.meta.url).pathname);
const DIST = path.join(HERE, "dist");
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png",
                ".webmanifest": "application/manifest+json" };

export async function p2pChecks({ origin, check }) {
  const browser = await chromium.launch({ args: ["--disable-features=WebRtcHideLocalIpsWithMdns"] });
  const page = async () => {
    const ctx = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"] });
    const p = await ctx.newPage();
    p.on("pageerror", (e) => check("p2p: sem erro na página", false, e.message));
    return { ctx, p };
  };
  const noStun = async (p) => { await p.click(".settings summary"); await p.uncheck("#stun"); };
  const logText = (p) => p.textContent("#log");
  // the safety code shown next to a member's name
  const codeOf = async (p, nick) => {
    await p.waitForFunction((n) => [...document.querySelectorAll("#members li")]
      .some((li) => li.querySelector(".nick").textContent === n && /\d{5}/.test(li.textContent)), nick, { timeout: 20000 });
    return p.evaluate((n) => [...document.querySelectorAll("#members li")]
      .find((li) => li.querySelector(".nick").textContent === n).querySelector(".code").textContent.replace(" · código ", ""), nick);
  };
  // what the pages of the current step show, reported if the step times out
  let pages = [];
  const state = (p) => p.evaluate(() => ({
    status: document.querySelector("#status").textContent,
    screen: ["start", "invite", "join", "reply", "handoff", "chat"].filter((id) => !document.getElementById(id).hidden),
    members: [...document.querySelectorAll("#members li")].slice(0, 4).map((li) => li.textContent),
    log: document.querySelector("#log").textContent.slice(-200),
  })).catch((e) => String(e));
  try {
    // the page itself: light, installable
    const files = fs.readdirSync(path.join(DIST, "p2p"));
    const code = ["index.html", "p2p.js", "style.css"].reduce((n, f) => n + fs.statSync(path.join(DIST, "p2p", f)).size, 0);
    check("p2p: página leve (HTML+JS+CSS < 40 KB, sem Python)", code < 40000 && !files.some((f) => /wasm|zip/.test(f)),
          `${code} bytes`);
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
    await m.tap(".settings summary");
    const touch = await m.evaluate(() => ({
      wide: document.documentElement.scrollWidth > document.documentElement.clientWidth,
      small: [...document.querySelectorAll("button, input:not([type=checkbox]), textarea, summary, label.row")]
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
    check("p2p: STUN desligado por padrão (o convite não leva o IP público)", !(await a.p.isChecked("#stun")));
    await noStun(a.p);
    await a.p.fill("#nick", "ana");
    await a.p.click("#make");
    await a.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    const invite = await a.p.inputValue("#invite-link");
    check("p2p: convite é um link com o código no fragmento", invite.startsWith(origin + "/p2p/#c="), invite.slice(0, 60));
    check("p2p: convite curto o bastante para mandar numa mensagem", invite.length < 3000, `${invite.length} caracteres`);

    // 2. bia opens it in another browser, accepts, gets the answer
    const b = await page();
    await b.p.goto(invite);
    await b.p.waitForSelector("#join:not([hidden])");
    check("p2p: convite mostra de quem é", (await b.p.textContent("#join-from")) === "ana");
    check("p2p: o código sai da barra de endereço", (await b.p.evaluate(() => location.hash)) === "");
    await noStun(b.p);
    await b.p.fill("#join-nick", "bia");
    await b.p.click("#join-go");
    await b.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    const reply = await b.p.inputValue("#reply-link");
    check("p2p: resposta é outro link", reply.startsWith(origin + "/p2p/#r="));

    // a broken answer and an answer to another invite are refused, nothing breaks
    await a.p.fill("#answer-in", "!!!"); await a.p.click("#answer-go");
    await a.p.waitForFunction(() => /resposta inválida/.test(document.querySelector("#status").textContent));
    const other = reply.split("#r=")[1];
    const forged = Buffer.from(zlib.deflateRawSync(Buffer.from(JSON.stringify({
      ...JSON.parse(zlib.inflateRawSync(Buffer.from(other, "base64url")).toString()), id: "outroConvite1" }))))
      .toString("base64url");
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
    check("p2p: mesmo código de segurança nos dois lados", codeA === codeB && /^\d{5}( \d{5}){5}$/.test(codeA),
          `${codeA} / ${codeB}`);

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
    await noStun(c3.p); await c3.p.fill("#join-nick", "caio"); await c3.p.click("#join-go");
    await c3.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    await a.p.fill("#more-answer", await c3.p.inputValue("#reply-link")); await a.p.click("#more-go");
    await c3.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 });
    const meshed = async (p, nick) => {
      await p.waitForFunction((n) => [...document.querySelectorAll("#members li")]
        .some((li) => li.querySelector(".nick").textContent === n && li.querySelector(".code")), nick, { timeout: 20000 });
    };
    await meshed(c3.p, "bia"); await meshed(b.p, "caio"); await meshed(c3.p, "ana"); await meshed(a.p, "caio");
    check("p2p: grupo de três, todos ligados direto entre si", true);
    const bc3 = await codeOf(b.p, "caio"), c3b = await codeOf(c3.p, "bia");
    check("p2p: código de segurança bia–caio igual nos dois lados (ligação feita através de ana)",
          bc3 === c3b && bc3 !== codeA, `${bc3} / ${c3b}`);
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
    await c.p.goto(origin + "/p2p/"); await noStun(c.p); await c.p.click("#make");
    await c.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    await d.p.goto(await c.p.inputValue("#invite-link")); await noStun(d.p); await d.p.click("#join-go");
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

    // 6b. a hostile member: right after its hello it announces 40 members that do
    // not exist. The list stays bounded, and the links to nobody are dropped in
    // time, so the group still has room for real people.
    const host = await page(), evil = await page();
    pages = [["dona", host.p], ["hostil", evil.p]];
    await host.p.goto(origin + "/p2p/"); await noStun(host.p); await host.p.fill("#nick", "dona"); await host.p.click("#make");
    await host.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    await evil.ctx.addInitScript(() => {
      const send = RTCDataChannel.prototype.send;
      RTCDataChannel.prototype.send = function (data) {
        send.call(this, data);
        if (typeof data === "string" && data.startsWith('{"t":"hi"')) {
          // text that skips the sender's own cleaning: direction overrides, isolates, invisible marks
          send.call(this, JSON.stringify({ t: "m", text: "x\u202Eevil\u2066y\u2069\u061C\uFEFF\u2028\u200Bz\u0007" }));
          for (let i = 0; i < 40; i++) // ids below and above any real one: the host must start some links, wait for others
          send.call(this, JSON.stringify({ t: "join", id: (i % 2 ? "-------" : "zzzzzzz") + String(i).padStart(3, "0"), nick: "falso" + i }));
        }
      };
    });
    await evil.p.goto(await host.p.inputValue("#invite-link")); await noStun(evil.p); await evil.p.click("#join-go");
    await evil.p.waitForSelector("#reply:not([hidden])", { timeout: 20000 });
    await host.p.fill("#answer-in", await evil.p.inputValue("#reply-link")); await host.p.click("#answer-go");
    await host.p.waitForSelector("#chat:not([hidden])", { timeout: 20000 });
    await host.p.waitForFunction(() => document.querySelectorAll("#members li").length > 5, null, { timeout: 10000 });
    const listed = await host.p.evaluate(() => document.querySelectorAll("#members li").length);
    check("p2p: membro hostil não infla a lista sem limite", listed <= 24, `${listed} nomes`);
    await host.p.waitForFunction(() => document.querySelector("#log").textContent.includes("evil"), null, { timeout: 10000 });
    const shown = await host.p.textContent("#log");
    check("p2p: texto recebido sem controle, bidi ou invisíveis", shown.includes("xevilyz") &&
          !/[\u0000-\u0008\u000b-\u001f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/.test(shown),
          JSON.stringify(shown.slice(shown.indexOf("x"), shown.indexOf("x") + 20)));
    await host.p.waitForFunction(() => document.querySelectorAll("#members li").length === 1, null, { timeout: 45000 });
    check("p2p: ligações para membros que não existem caem e liberam o lugar", await host.p.isEnabled("#more"));
    for (const x of [host, evil]) await x.ctx.close();

    // 6c. hostile answers pasted in: a decompression bomb (tiny code, megabytes of
    // JSON) and 200 random or mangled codes are all refused, the page stays usable
    const f = await page();
    await f.p.goto(origin + "/p2p/"); await noStun(f.p); await f.p.click("#make");
    await f.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    const bomb = zlib.deflateRawSync(Buffer.from('{"v":2,"x":"' + "A".repeat(4_000_000) + '"}'), { level: 9 }).toString("base64url");
    await f.p.fill("#answer-in", bomb); await f.p.click("#answer-go");
    await f.p.waitForFunction(() => /resposta inválida/.test(document.querySelector("#status").textContent), null, { timeout: 10000 });
    check("p2p: bomba de descompressão recusada", /grande demais/.test(await f.p.textContent("#status")), `${bomb.length} caracteres`);
    const valid = (await f.p.inputValue("#invite-link")).split("#c=")[1];
    let refused = 0;
    for (let i = 0; i < 200; i++) {
      const kind = i % 4;
      const junk = kind === 0 ? Buffer.from(Array.from({ length: 1 + (i * 37) % 900 }, (_, j) => (i * 131 + j * 17) % 256)).toString("base64url")
        : kind === 1 ? valid.slice(0, (i * 13) % valid.length)
        : kind === 2 ? valid.split("").reverse().join("")
        : zlib.deflateRawSync(Buffer.from(JSON.stringify({ v: 2, id: "x".repeat(i % 40), from: i, sdp: i % 2 ? 1 : "", nick: { a: i } }))).toString("base64url");
      await f.p.fill("#answer-in", junk);
      await f.p.evaluate(() => { document.querySelector("#status").textContent = ""; });
      await f.p.click("#answer-go");
      await f.p.waitForFunction(() => document.querySelector("#status").textContent !== "", null, { timeout: 5000 });
      if (/resposta inválida/.test(await f.p.textContent("#status"))) refused++;
    }
    check("p2p: 200 respostas aleatórias ou adulteradas, todas recusadas", refused === 200 && await f.p.isVisible("#invite"),
          `${refused}/200`);
    await f.ctx.close();

    // 6d. an invite or answer whose SDP carries a second, different DTLS
    // fingerprint (one the safety code could cover while DTLS uses the other)
    const twoPrints = (code) => {
      const obj = JSON.parse(zlib.inflateRawSync(Buffer.from(code, "base64url")).toString());
      obj.sdp = obj.sdp.replace(/^(a=fingerprint:.*)$/m, "$1\r\na=fingerprint:sha-256 " +
        Array.from({ length: 32 }, (_, i) => (i * 7 + 1).toString(16).padStart(2, "0")).join(":").toUpperCase());
      return zlib.deflateRawSync(Buffer.from(JSON.stringify(obj))).toString("base64url");
    };
    const g = await page();
    await g.p.goto(origin + "/p2p/#c=" + twoPrints(valid));
    await g.p.waitForFunction(() => /convite inválido/.test(document.querySelector("#status").textContent)
      || !document.querySelector("#join").hidden, null, { timeout: 10000 });
    check("p2p: convite com dois fingerprints DTLS diferentes é recusado", await g.p.isVisible("#start") && !(await g.p.isVisible("#join")));
    await g.ctx.close();
    const h = await page();
    await h.p.goto(origin + "/p2p/"); await h.p.click("#make");
    await h.p.waitForSelector("#invite:not([hidden])", { timeout: 20000 });
    await h.p.fill("#answer-in", twoPrints(reply.split("#r=")[1])); await h.p.click("#answer-go");
    await h.p.waitForFunction(() => /resposta inválida/.test(document.querySelector("#status").textContent), null, { timeout: 10000 });
    check("p2p: resposta com dois fingerprints DTLS diferentes é recusada",
          /outra versão/.test(await h.p.textContent("#status")) && await h.p.isVisible("#invite"));
    await h.ctx.close();

    // 7. an invalid invite in the address: a message, the start screen
    const e = await page();
    await e.p.goto(origin + "/p2p/#c=AAAA");
    await e.p.waitForFunction(() => /convite inválido/.test(document.querySelector("#status").textContent));
    check("p2p: convite inválido não quebra a página", await e.p.isVisible("#start"));
    await e.ctx.close();
  } catch (err) {
    const seen = [];
    for (const [who, p] of pages) seen.push(`${who}=${JSON.stringify(await state(p))}`);
    check("p2p: fluxo completo", false, String(err).split("\n")[0] + (seen.length ? " | " + seen.join(" | ") : ""));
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
