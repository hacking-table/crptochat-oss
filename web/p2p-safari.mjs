// The serverless page (web/dist/p2p) in Apple's Safari, against Chromium: the emoji,
// messages past a key renewal, a file and a photo, both ways, each one inviting.
//
//   node web/p2p-safari.mjs mac        Safari on this Mac
//   IPHONE=<udid> node web/p2p-safari.mjs iphone     Safari on that simulated iPhone, already on
//
// Only on macOS, after build.py. safaridriver comes with the system; it has to be
// allowed once ("sudo safaridriver --enable"). Everything a person does is done from
// inside the page, by the same code in both browsers.
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { chromium } from "playwright";

const HERE = path.dirname(new URL(import.meta.url).pathname);
const DIST = path.join(HERE, "dist");
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png",
                ".webmanifest": "application/manifest+json" };
const target = process.argv[2];
const CAPS = {
  mac: { browserName: "safari" },
  iphone: { browserName: "safari", platformName: "iOS", "safari:useSimulator": true, "safari:deviceUDID": process.env.IPHONE },
}[target];
if (!CAPS) { console.error("uso: node web/p2p-safari.mjs mac|iphone"); process.exit(2); }

let failures = 0;
const check = (label, ok, extra = "") => {
  console.log(`${ok ? "ok " : "FALHOU"}  ${target}: ${label}${extra ? ": " + extra : ""}`);
  if (!ok) failures++;
};
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

// ------------------------------------------------------------ the two browsers
// Both have: go(url), run(function, ...arguments), shot(file), close()

const PORT = 4723;
async function driver(method, route, body) {
  const res = await fetch(`http://localhost:${PORT}${route}`, { method, body: body && JSON.stringify(body), headers: { "Content-Type": "application/json" } });
  const { value } = await res.json();
  if (!res.ok) throw new Error(`safaridriver: ${value.error}: ${value.message}`);
  return value;
}

async function safari() {
  const { sessionId, capabilities } = await driver("POST", "/session", { capabilities: { alwaysMatch: CAPS } });
  const at = `/session/${sessionId}`;
  return {
    about: `${capabilities.browserName} ${capabilities.browserVersion} (${capabilities.platformName})`,
    go: (url) => driver("POST", at + "/url", { url }),
    run: (fn, ...args) => driver("POST", at + "/execute/sync", { script: `return (${fn}).apply(null, arguments)`, args }),
    shot: async (file) => fs.writeFileSync(file, Buffer.from(await driver("GET", at + "/screenshot"), "base64")),
    close: () => driver("DELETE", at),
  };
}

async function chrome() {
  const browser = await chromium.launch({ args: ["--disable-features=WebRtcHideLocalIpsWithMdns"] });
  const p = await browser.newPage();
  return {
    about: `Chromium ${browser.version()}`,
    go: (url) => p.goto(url),
    run: (fn, ...args) => p.evaluate(`(${fn}).apply(null, ${JSON.stringify(args)})`),
    shot: (file) => p.screenshot({ path: file }),
    close: () => browser.close(),
  };
}

// ------------------------------------------------------------ what a person does

const state = (b) => b.run(() => JSON.stringify({ url: location.pathname, status: document.querySelector("#status")?.textContent,
  members: document.querySelector("#members")?.textContent, log: document.querySelector("#log")?.textContent.slice(-300) })).catch(String);

async function until(b, what, fn, ...args) {
  for (const end = Date.now() + 40000; Date.now() < end; await sleep(150)) {
    const got = await b.run(fn, ...args);
    if (got) return got;
  }
  throw new Error(`${b.about}: ${what} não aconteceu | ${await state(b)}`);
}
const click = (b, sel) => b.run((s) => { document.querySelector(s).click(); }, sel);
const fill = (b, sel, text) => b.run((s, t) => { document.querySelector(s).value = t; }, sel, text);
const shown = (b, sel) => until(b, sel, (s) => !document.querySelector(s).hidden, sel);
const said = (b, text) => until(b, `"${text}"`, (t) => document.querySelector("#log").textContent.includes(t), text);
const say = (b, text) => b.run((t) => { document.querySelector("#text").value = t; document.querySelector("#send button").click(); }, text);

async function connect(host, guest, origin) {
  await host.go(origin + "/p2p/");
  await shown(host, "#start");
  await fill(host, "#nick", "ana"); await click(host, "#make"); await shown(host, "#invite");
  const dark = await host.run(() => {
    const c = document.querySelector("#invite-qr"), d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
    let n = 0; for (let i = 0; i < d.length; i += 4) if (d[i] === 0 && d[i + 3] === 255) n++;
    return n / (c.width * c.height);
  });
  check(`${host.about}: QR code do convite desenhado`, dark > 0.2 && dark < 0.6, dark.toFixed(2));
  await guest.go(await host.run(() => document.querySelector("#invite-link").value));
  await shown(guest, "#join");
  await fill(guest, "#join-nick", "bia"); await click(guest, "#join-go"); await shown(guest, "#reply");
  await fill(host, "#answer-in", await guest.run(() => document.querySelector("#reply-link").value));
  await click(host, "#answer-go");
  await shown(host, "#chat"); await shown(guest, "#chat");
}

const emoji = async (b) => {
  await until(b, "conferir", () => document.querySelector("#members .verify"));
  await click(b, "#members .verify");
  return b.run(() => [...document.querySelectorAll("#check-emoji .name")].map((e) => e.textContent.trim()));
};

// `kind` "file": 1.5 MB of random bytes; "photo": a red PNG, that the page turns into
// the JPEG it sends. Returns the hash of what went.
async function send(b, kind, name) {
  await b.run((k, n) => {
    window.sent = "";
    const note = (blob) => blob.arrayBuffer().then((all) => crypto.subtle.digest("SHA-256", all))
      .then((h) => { window.sent = [...new Uint8Array(h)].join(); });
    const give = (blob) => {
      const d = new DataTransfer(), input = document.querySelector(`#${k}-in`);
      d.items.add(new File([blob], n, { type: blob.type }));
      input.files = d.files;
      if (k === "file") note(blob);
      else {
        const proto = HTMLCanvasElement.prototype, make = proto.toBlob;
        proto.toBlob = function (done, ...how) {
          proto.toBlob = make;
          make.call(this, (jpeg) => { if (jpeg) note(jpeg); done(jpeg); }, ...how);
        };
      }
      input.dispatchEvent(new Event("change"));
    };
    if (k === "photo") {
      const c = document.createElement("canvas"); c.width = 2400; c.height = 1200;
      const g = c.getContext("2d", { willReadFrequently: true }); g.fillStyle = "#c03"; g.fillRect(0, 0, 2400, 1200);
      c.toBlob(give, "image/png");
    } else {
      give(new Blob(Array.from({ length: 24 }, () => crypto.getRandomValues(new Uint8Array(62500)))));
    }
  }, kind, name);
  return until(b, "escolher " + name, () => window.sent);
}

// Accepts the last offer; the hash of what "salvar" would save.
async function receive(b, text) {
  await said(b, text);
  await b.run(() => {
    window.got = "";
    const make = URL.createObjectURL;
    URL.createObjectURL = (blob) => {
      URL.createObjectURL = make;
      blob.arrayBuffer().then((all) => crypto.subtle.digest("SHA-256", all)).then((h) => { window.got = [...new Uint8Array(h)].join(); });
      return make.call(URL, blob);
    };
    [...document.querySelectorAll("#log button")].filter((x) => x.textContent === "receber").pop().click();
  });
  return until(b, "receber " + text, () => window.got);
}

async function talk(host, guest, origin) {
  const who = `${host.about} convida ${guest.about}`;
  await connect(host, guest, origin);
  const [one, two] = [await emoji(host), await emoji(guest)];
  check(`${who}: mesmos seis emojis`, one.length === 6 && one.every(Boolean) && one.join() === two.join(), `${one} / ${two}`);
  await host.run(() => {                          // who invited starts each renewal, with a new pair of keys
    const make = crypto.subtle.generateKey;
    window.pairs = 0;
    crypto.subtle.generateKey = function (...a) { window.pairs++; return make.apply(this, a); };
  });
  for (let i = 0; i < 60; i++) await say(host, `m${i}.`);         // past a key renewal
  await said(guest, "m59."); await say(guest, "volta"); await said(host, "bia: volta");
  const lines = await guest.run(() => [...document.querySelectorAll("#log .them")].map((p) => p.lastChild.data).join(" "));
  const pairs = await host.run(() => window.pairs);
  check(`${who}: mensagens nos dois sentidos, todas e em ordem`, lines === Array.from({ length: 60 }, (_, i) => `m${i}.`).join(" "), `${lines.length}`);
  check(`${who}: a chave foi trocada no caminho`, pairs >= 1, `${pairs} vez`);
  for (const [from, to, nick] of [[host, guest, "ana"], [guest, host, "bia"]]) {
    const sent = await send(from, "file", `de ${nick}.bin`);
    check(`${who}: arquivo de ${nick} chega inteiro`, await receive(to, `${nick}: arquivo de ${nick}.bin`) === sent);
    const jpeg = await send(from, "photo", "x.png");
    check(`${who}: foto de ${nick} chega inteira`, await receive(to, `${nick}: foto (`) === jpeg);
    const [width, red] = await until(to, "foto na tela", () => {
      const c = [...document.querySelectorAll("#log .them canvas.photo")].pop();
      return c && [c.width, [...c.getContext("2d").getImageData(9, 9, 1, 1).data]];
    });
    check(`${who}: foto de ${nick} aparece`, width === 1024 && red[0] > 170 && red[1] < 60 && red[2] < 100 && red[3] === 255, `${width} ${red}`);
  }
}

// ------------------------------------------------------------------- run

const site = http.createServer((req, res) => {
  const rel = decodeURIComponent(new URL(req.url, "http://x").pathname).replace(/^\/+/, "").replace(/\/$/, "/index.html");
  const file = path.join(DIST, rel);
  if (!file.startsWith(DIST + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "Content-Type": TYPES[path.extname(file)] || "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
});
await new Promise((ok) => site.listen(0, ok));
const origin = `http://localhost:${site.address().port}`;
const server = spawn("safaridriver", ["-p", String(PORT)], { stdio: "inherit" });
let apple, other;
try {
  // with the simulated iPhone just started, the Mac is slow: it has passed 10 s
  for (let i = 0; ; i++) { try { await driver("GET", "/status"); break; } catch (err) { if (i === 90 || server.exitCode !== null || server.signalCode) throw new Error("o safaridriver não abriu: " + (err.cause?.code ?? err.message)); await sleep(1000); } }
  for (let i = 1; !apple; i++) {                  // the first start of a simulated iPhone may take too long
    try { apple = await safari(); } catch (err) { if (i === 6) throw err; console.log(`--   tentativa ${i}: ${err.message}`); await sleep(5000); }
  }
  other = await chrome();
  console.log(`--   ${apple.about} com ${other.about}`);
  await talk(apple, other, origin);
  if (process.env.SHOTS) await apple.shot(path.join(process.env.SHOTS, `${target}.png`));
  await other.close();
  other = await chrome();
  await apple.go("about:blank");
  await talk(other, apple, origin);
} catch (err) {
  check("fluxo completo", false, String(err));
  if (process.env.SHOTS && apple) await apple.shot(path.join(process.env.SHOTS, `${target}-falha.png`)).catch(() => {});
} finally {
  if (apple) await apple.close().catch(() => {});
  if (other) await other.close().catch(() => {});
  server.kill();
  site.close();
}
process.exit(failures ? 1 : 0);
