"""Links do site para as páginas do cliente web: cada /web/... aponta para algo que o build publica."""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "site" / "downloads" / "index.html"
sys.path.insert(0, str(ROOT / "packaging"))

import deploy_lib


def web_links(html: str) -> set[str]:
    return set(re.findall(r'href="(/web/[^"#?]*)"', html))


def test_home_links_to_the_serverless_page():
    # the deploy serves web/dist at /web/, and web/build.py copies web/p2p/ to dist/p2p/
    for page in (INDEX.read_text(encoding="utf-8"),
                 deploy_lib.root_index_from_downloads(INDEX.read_text(encoding="utf-8"))):
        assert "/web/p2p/" in web_links(page)
        assert 'href="#sem-servidor"' in page and 'id="sem-servidor"' in page
    assert (ROOT / "web" / "p2p" / "index.html").is_file()


def test_every_web_link_has_a_page_behind_it():
    sources = {"/web/": ROOT / "web" / "src" / "index.html", "/web/p2p/": ROOT / "web" / "p2p" / "index.html"}
    links = web_links(INDEX.read_text(encoding="utf-8"))
    assert links <= set(sources), f"link sem página conhecida: {links - set(sources)}"
    for link in links:
        assert sources[link].is_file(), link
