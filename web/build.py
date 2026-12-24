#!/usr/bin/env python3
"""Build web/dist/: the static site of the browser client.

    python3 web/fetch_vendor.py      # once: downloads and verifies vendor/
    (cd web && npm ci)               # once: the build runs Pyodide under Node
    python3 web/build.py             # dist/: the page, the runtime and the bytecode

The page loads Python already compiled (precompile.mjs runs Pyodide's own
Python at build time): py/python_stdlib.zip (the standard library),
py/site.zip (Textual, Rich..., the crptochat package from this repository and
web/py/crptoweb) and py/later.zip (Pygments, fetched once the chat is open).
Every zip is deterministic (fixed dates and order, hash-based .pyc), so the
same commit builds the same bytes. dist/SHA256SUMS lists every file, for
comparing what a host serves with what was built.

dist/p2p/ is a separate, light page (about 100 KB of plain JavaScript, no Python):
a conversation straight between two browsers, by invite, with no chat server.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile

import icons

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DIST = os.path.join(HERE, "dist")
FIXED = (1980, 1, 1, 0, 0, 0)
SKIP_MODULES = {"server.py", "webgate.py", "admin.py", "dash.py", "stats.py", "selftest.py",   # server side
                "ktaudit.py"}                                                                  # command line only
P2P_LICENSES = {"kem.js": "/*! @noble/post-quantum, curves, hashes - MIT License (c) Paul Miller (paulmillr.com) */",
                "qr.js": "/*! uqr - MIT License (c) Anthony Fu; QR Code generator (c) Project Nayuki */"}


def app_zip(path: str) -> None:
    entries = []
    for base, pkg in ((ROOT, "crptochat"), (os.path.join(HERE, "py"), "crptoweb")):
        for name in sorted(os.listdir(os.path.join(base, pkg))):
            if name.endswith(".py") and not (pkg == "crptochat" and name in SKIP_MODULES):
                entries.append((f"{pkg}/{name}", os.path.join(base, pkg, name)))
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arc, src in entries:
            info = zipfile.ZipInfo(arc, FIXED)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            with open(src, "rb") as fh:
                zf.writestr(info, fh.read())


def bundle(name: str, out_dir: str) -> None:
    """web/p2p/<name> and the pinned npm package it re-exports, as one plain file."""
    subprocess.run(["node", os.path.join(HERE, "node_modules", "esbuild", "bin", "esbuild"),
                    os.path.join(HERE, "p2p", name), "--bundle", "--minify", "--format=esm",
                    "--target=es2022", "--legal-comments=inline", "--log-level=warning",
                    f"--banner:js={P2P_LICENSES[name]}", "--allow-overwrite",
                    "--outfile=" + os.path.join(out_dir, name)],
                   check=True, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def main() -> int:
    if not os.path.isfile(os.path.join(HERE, "vendor", "manifest.json")):
        print("falta web/vendor/: rode antes python3 web/fetch_vendor.py", file=sys.stderr)
        return 1
    if os.path.isdir(DIST):
        shutil.rmtree(DIST)
    if not os.path.isdir(os.path.join(HERE, "node_modules", "ws")) \
            or not os.path.isdir(os.path.join(HERE, "node_modules", "esbuild")):
        print("falta web/node_modules/: rode antes (cd web && npm ci)", file=sys.stderr)
        return 1
    # Everything but the page and the service worker lives under b/<build id>/: a page
    # of one build can only ever ask for files of that build (at worst a 404 once the
    # host serves another build; never a file of another build).
    stage = os.path.join(DIST, "b", "_")
    shutil.copytree(os.path.join(HERE, "src"), stage, ignore=shutil.ignore_patterns("index.html", "sw.js"))
    vendor = os.path.join(stage, "vendor")
    shutil.copytree(os.path.join(HERE, "vendor"), vendor)
    app = os.path.join(HERE, "app.zip.tmp")
    app_zip(app)
    try:
        # On Windows the cryptography wheel aborts under Node; Chromium (the real
        # target) runs it fine. WEB_PRECOMPILE_BROWSER=1 uses that path for local
        # builds there. CI keeps the default, which does not need a browser.
        tool = "precompile-browser.mjs" if os.environ.get("WEB_PRECOMPILE_BROWSER") else "precompile.mjs"
        subprocess.run(["node", os.path.join(HERE, tool), os.path.join(HERE, "vendor"), app,
                        os.path.join(stage, "py")], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        bundle("kem.js", stage)          # the chat's ML-KEM-768 too: Pyodide's OpenSSL has none
    except FileNotFoundError:
        print("o build precisa do Node 18+ (node no PATH)", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as exc:
        sys.stderr.write(exc.stderr.decode(errors="replace")[-2000:])
        return 1
    finally:
        os.remove(app)
    # what the page no longer fetches: replaced by the precompiled zips
    shutil.rmtree(os.path.join(vendor, "wheels"))
    os.remove(os.path.join(vendor, "pyodide", "python_stdlib.zip"))
    # the build id: a hash of every file of the build
    staged = sorted(os.path.relpath(os.path.join(b, f), stage).replace(os.sep, "/")
                    for b, _d, fs in os.walk(stage) for f in fs)
    digest = hashlib.sha256()
    for rel in staged:
        with open(os.path.join(stage, rel), "rb") as fh:
            digest.update(rel.encode() + b"\0" + hashlib.sha256(fh.read()).digest())
    build_id = digest.hexdigest()[:16]
    base = f"b/{build_id}"
    os.rename(stage, os.path.join(DIST, base))
    with open(os.path.join(HERE, "src", "index.html"), encoding="utf-8") as fh:
        page = fh.read()
    if page.count("__BUILD_DIR__") < 2:   # stylesheet + module script (xterm loads later, from main.js)
        print("src/index.html sem __BUILD_DIR__ nos links", file=sys.stderr)
        return 1
    with open(os.path.join(DIST, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(page.replace("__BUILD_DIR__", base))
    # the service worker caches exactly this build's files, under this build's id
    files = ["index.html"] + [f"{base}/{rel}" for rel in staged]
    with open(os.path.join(HERE, "src", "sw.js"), encoding="utf-8") as fh:
        text = fh.read()
    with open(os.path.join(DIST, "sw.js"), "w", encoding="utf-8") as fh:
        fh.write(text.replace('"__BUILD__"', json.dumps(build_id)).replace("__FILES__", json.dumps(files)))
    # the serverless page (p2p/): plain files, no Python and nothing from b/<build>/
    p2p = os.path.join(DIST, "p2p")
    shutil.copytree(os.path.join(HERE, "p2p"), p2p, ignore=shutil.ignore_patterns("*.mjs"))
    icons.write(p2p)
    # scripts and style go under a/<their hash>/: a page never runs the files of
    # another build, whatever the browser has in its cache
    parts = os.path.join(p2p, "a", "_")
    os.makedirs(parts)
    for name in sorted(os.listdir(p2p)):
        if name.endswith((".js", ".css")):
            os.rename(os.path.join(p2p, name), os.path.join(parts, name))
    # its two dependencies (the ML-KEM-768 and the QR code), pinned by hash in
    # package-lock.json, become one plain file each: the page's own code stays as written
    try:
        for name in ("kem.js", "qr.js"):
            bundle(name, parts)
    except subprocess.CalledProcessError as exc:
        sys.stderr.write(exc.stderr.decode(errors="replace")[-2000:])
        return 1
    digest = hashlib.sha256()
    for name in sorted(os.listdir(parts)):
        with open(os.path.join(parts, name), "rb") as fh:
            digest.update(name.encode() + b"\0" + hashlib.sha256(fh.read()).digest())
    assets = f"a/{digest.hexdigest()[:16]}"
    os.rename(parts, os.path.join(p2p, assets))
    with open(os.path.join(p2p, "index.html"), encoding="utf-8") as fh:
        page = fh.read()
    for ref in ('href="style.css"', 'src="p2p.js"'):
        if page.count(ref) != 1:
            print(f"p2p/index.html sem {ref}", file=sys.stderr)
            return 1
        attr, name = ref.rstrip('"').split('="')
        page = page.replace(ref, f'{attr}="{assets}/{name}"')
    with open(os.path.join(p2p, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(page)
    sums = []
    for base, _dirs, files in os.walk(DIST):
        for name in files:
            path = os.path.join(base, name)
            with open(path, "rb") as fh:
                sums.append(f"{hashlib.sha256(fh.read()).hexdigest()}  {os.path.relpath(path, DIST)}")
    with open(os.path.join(DIST, "SHA256SUMS"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(sums, key=lambda s: s.split("  ")[1])) + "\n")
    total = sum(os.path.getsize(os.path.join(b, f)) for b, _d, fs in os.walk(DIST) for f in fs)
    print(f"web/dist/ pronto: build {build_id}, {len(sums)} arquivos, {total / 1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
