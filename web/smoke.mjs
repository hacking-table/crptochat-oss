// Smoke test of web/dist (CI): loads the build the way main.js does, under Node,
// and checks that the precompiled bytecode imports and works.
//
//   node web/smoke.mjs
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

// everything of the build is under dist/b/<build id>/
const root = path.join(path.dirname(new URL(import.meta.url).pathname), "dist");
const builds = fs.readdirSync(path.join(root, "b"));
if (builds.length !== 1) throw new Error(`esperava um build em dist/b/, achei ${builds.length}`);
const dist = path.join(root, "b", builds[0]) + "/";
const page = fs.readFileSync(path.join(root, "index.html"), "utf8");
for (const ref of ["main.js", "style.css"]) {
  if (!page.includes(`b/${builds[0]}/${ref}`)) throw new Error(`index.html não aponta para b/${builds[0]}/${ref}`);
}
// xterm is loaded after the login, so it is no longer a link in index.html.
const client = fs.readFileSync(path.join(dist, "main.js"), "utf8");
for (const ref of ['import("./vendor/xterm/xterm.mjs"', 'import("./vendor/xterm/addon-fit.mjs"', 'vendor/xterm/xterm.css']) {
  if (!client.includes(ref)) throw new Error(`main.js não carrega ${ref} sob demanda`);
}
const { loadPyodide } = await import(dist + "vendor/pyodide/pyodide.mjs");
const gz = (name) => new Uint8Array(zlib.gunzipSync(fs.readFileSync(dist + "py/" + name)));
const py = await loadPyodide({ indexURL: dist + "vendor/pyodide/", stdLibURL: dist + "py/python_stdlib.zip",
                               stdout: () => {}, stderr: () => {} });
await py.loadPackage(["cryptography"], { messageCallback: () => {} });
py.unpackArchive(gz("site.zip.gz"), "zip", { extractDir: "/" });

const run = (label, code) => {
  try {
    console.log(`ok  ${label}: ${py.runPython(code)}`);
  } catch (err) {
    console.log(`FALHOU  ${label}: ${String(err.message).split("\n").slice(-4).join(" | ")}`);
    process.exitCode = 1;
  }
};

// 1. what the page imports before the login, with only the boot part of the stdlib
run("boot sem o resto da stdlib", `
import sys, importlib
sys.path.insert(0, "/app"); importlib.invalidate_caches()
import crptoweb.boot, crptoweb.keys
crptoweb.boot.prepare()
"crptoweb.boot, crptoweb.keys (sem Textual)"`);

// 1b. the rest of what runs in the page: the WebSocket transport, the Textual driver, the client
run("transporte, driver e cliente", `
import crptoweb.net, crptoweb.driver
from crptoweb.wire import check_url
from crptochat.client import ChatClient
assert crptoweb.net.WebSocketStream and issubclass(crptoweb.driver.XtermDriver, __import__("textual.driver").driver.Driver)
assert check_url("wss://chat.exemplo.org") == ("chat.exemplo.org", 443, True)
"crptoweb.net, crptoweb.driver, ChatClient"`);

// 2. a key made and opened in the browser's file system
run("chave", `
from crptoweb import keys
made = keys.create_key("smoke", "senha-do-smoke")
assert keys.check_passphrase("smoke", "senha-do-smoke") == made
keys.export_key("smoke")[:12]`);

// 2b. the post-quantum layer: Pyodide's OpenSSL has no ML-KEM, kem.js gives it.
// A KEM that is wrong must not go in; the right one runs the real protocol.
const { ml_kem768 } = await import(dist + "kem.js");
const wrong = (change) => ({ ...ml_kem768, ...change });
py.globals.set("kem", ml_kem768);
py.globals.set("bad_kems", [
  wrong({ encapsulate: (pk) => ml_kem768.encapsulate(pk) }),        // not the known secret
  wrong({ decapsulate: () => new Uint8Array(32) }),
  wrong({ keygen: () => ml_kem768.keygen() }),
]);
run("camada pós-quântica no navegador", `
import os, time
from crptochat import crypto
from crptoweb import pq
assert not crypto.HAS_MLKEM, "o OpenSSL do Pyodide já tem ML-KEM: o kem.js pode sair"
refused = 0
for bad in bad_kems:
    try:
        pq.install(bad)
    except RuntimeError:
        refused += 1
assert refused == 3 and not crypto.HAS_MLKEM, refused
pq.install(kem)
assert crypto.HAS_MLKEM
try:
    crypto.kem_encap(b"\\xff" * crypto.KEM_PUB)
except crypto.CryptoError:
    pass
else:
    raise AssertionError("aceitou uma chave pública inválida")
ia, ib = os.urandom(32), os.urandom(32)
da, db = crypto.x_generate(), crypto.x_generate()
ka, kb = crypto.kem_generate(), crypto.kem_generate()
root = crypto.pair_key(da, crypto.x_pub(db), ia, ib)
a = crypto.DoubleRatchet(root, ia, ib, da, crypto.x_pub(db), ka, crypto.kem_pub(kb))
b = crypto.DoubleRatchet(root, ib, ia, db, crypto.x_pub(da), kb, crypto.kem_pub(ka))
if a.send_ct is None:
    a, b = b, a
for i in range(3):
    assert b.decrypt(a.encrypt(b"oi", b"x"), b"x") == b"oi" and a.decrypt(b.encrypt(b"oi", b"y"), b"y") == b"oi"
assert all(r.pq_sent and r.pq_received for r in (a, b))
t = time.time()
for _ in range(20):
    k = crypto.kem_generate(); s, ct = crypto.kem_encap(crypto.kem_pub(k)); assert crypto.kem_decap(k, ct) == s
f"ML-KEM-768 pelo kem.js, {(time.time() - t) * 50:.1f} ms por troca (gerar, encapsular, abrir)"`);

// 3. the zips fetched while the person types: rest of the stdlib and Pygments
for (const name of ["stdlib-rest.zip", "later.zip"]) py.FS.writeFile("/lib/" + name, gz(name + ".gz"));
run("stdlib restante e pygments", `
import crptoweb.mount
for name in ("/lib/stdlib-rest.zip", "/lib/later.zip"):
    crptoweb.mount.mount(name)                    # as main.js does
import urllib.request, zipfile, wave
import crptochat.update, crptochat.audio, crptochat.relayfile
from rich.console import Console
from rich.syntax import Syntax
c = Console(record=True, width=40, color_system="truecolor")
c.print(Syntax("x = 1", "python"))
assert "\\x1b[" in c.export_text(styles=True)
"urllib, zipfile, wave, update/audio/relayfile, pygments"`);

// 3b. submodules of packages that came from the boot zip but live in the later
// one: codecs are looked up by name when first used ("idna" for any https host)
run("codecs depois do boot e modo navegador", `
import codecs, crptochat.tui
for name in ("idna", "cp1252", "latin-1", "utf-16", "cp437", "mac-roman"):
    codecs.lookup(name)
assert "crptochat.acpt.app.br".encode("idna") == b"crptochat.acpt.app.br"
assert crptochat.tui.IN_BROWSER                   # no update check: the site updates the page
"idna e outros codecs; IN_BROWSER"`);

// 4. no source shipped: bytecode only (tracebacks have no source lines)
run("só bytecode", `
import crptochat.tui, textual, os
assert crptochat.tui.__file__.endswith(".pyc") and textual.__file__.endswith(".pyc"), (crptochat.tui.__file__, textual.__file__)
"crptochat.tui e textual vêm de .pyc"`);
