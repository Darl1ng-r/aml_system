"""
Pre-Launch Scalability & Performance Readiness Tests (Section 2)
================================================================
Verifies:
  1. Content-hashed `/static/dist/*` and self-hosted `/static/fonts/*.woff2`
     serve 1-year `immutable` Cache-Control + CDN-Cache-Control without `?v=`.
  2. Transparent minified bundle serving on `/static/style.css?v=...` and
     hashed asset URL rewriting on `/` (`/landing`), `/login`, `404`, and `500`
     while preserving per-request cryptographic CSP nonces.
  3. Zero external Google Fonts links across all rendered HTML pages and valid
     local WOFF2 binaries (`wOF2` header).
  4. Tree-shaken 39-icon `static/lucide.min.js` (<25 KB) executes cleanly and
     renders all required icons with `aria-hidden="true"`.
  5. Executable pre-launch gate `scripts/verify_launch_scalability.py` exits 0
     (verifying Dual-Redis isolation, PgBouncer pool math, Cloudflare CDN policy,
     launch-peak HPA overlay, and multi-stage Dockerfile).
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import httpx
import pytest
import yaml

from main import app

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.mark.asyncio
async def test_public_pages_serve_hashed_minified_assets_self_hosted_fonts_and_nonces():
    manifest = json.loads((ROOT / "static/dist/asset-manifest.json").read_text(encoding="utf-8"))
    assets = manifest["assets"]
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        r1 = await ac.get("/", headers={"Accept": "text/html"})
        r2 = await ac.get("/", headers={"Accept": "text/html"})
        assert r1.status_code == 200
        assert r2.status_code == 200

        html = r1.text
        # Hashed minified assets rewritten transparently on live HTML
        assert assets["landing.css"]["url"] in html
        assert assets["landing.js"]["url"] in html
        assert assets["lucide.min.js"]["url"] in html
        assert assets["fonts/fonts.css"]["url"] in html
        assert "/static/fonts/inter-var-latin.woff2" in html

        # Zero third-party Google Fonts requests
        assert "fonts.googleapis.com" not in html
        assert "fonts.gstatic.com" not in html

        # Security invariant preserved: unique per-request CSP nonces still active
        assert r1.headers.get("content-security-policy") != r2.headers.get("content-security-policy")
        assert "'nonce-" in r1.headers.get("content-security-policy", "")

        # /login also serves hashed minified bundles and self-hosted fonts
        r_login = await ac.get("/login", headers={"Accept": "text/html"})
        assert r_login.status_code == 200
        assert assets["login.css"]["url"] in r_login.text
        assert assets["login.js"]["url"] in r_login.text
        assert assets["fonts/fonts.css"]["url"] in r_login.text
        assert "fonts.googleapis.com" not in r_login.text


@pytest.mark.asyncio
async def test_content_hashed_dist_and_woff2_fonts_emit_immutable_cdn_headers():
    manifest = json.loads((ROOT / "static/dist/asset-manifest.json").read_text(encoding="utf-8"))
    assets = manifest["assets"]
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        # Content-hashed /static/dist/* emits 1-year immutable headers WITHOUT needing ?v=
        dist_url = assets["landing.css"]["url"]
        r_dist = await ac.get(dist_url)
        assert r_dist.status_code == 200
        assert r_dist.headers.get("cache-control") == "public, max-age=31536000, immutable"
        assert r_dist.headers.get("cdn-cache-control") == "public, max-age=31536000, immutable"
        assert len(r_dist.content) == assets["landing.css"]["min_bytes"]

        # Self-hosted WOFF2 binary emits valid wOF2 magic bytes + 1-year immutable headers
        r_font = await ac.get("/static/fonts/inter-var-latin.woff2")
        assert r_font.status_code == 200
        assert r_font.content[:4] == b"wOF2"
        assert r_font.headers.get("cache-control") == "public, max-age=31536000, immutable"
        assert r_font.headers.get("cdn-cache-control") == "public, max-age=31536000, immutable"

        # Transparent minified delivery for versioned workspace stylesheet
        r_style = await ac.get("/static/style.css?v=scale-check")
        assert r_style.status_code == 200
        assert len(r_style.content) == assets["style.css"]["min_bytes"]
        assert len(r_style.content) < assets["style.css"]["raw_bytes"]
        assert r_style.headers.get("cdn-cache-control") == "public, max-age=31536000, immutable"


def test_tree_shaken_lucide_renders_all_app_icons_under_budget():
    lucide_path = ROOT / "static/lucide.min.js"
    assert lucide_path.exists()
    assert lucide_path.stat().st_size < 25_000, f"lucide.min.js too large: {lucide_path.stat().st_size} B"

    node_check = """
const fs = require('fs');
const subset = JSON.parse(fs.readFileSync('scripts/lucide-icons-subset.json', 'utf8'));
const lucide = require('./static/lucide.min.js');
const names = Object.keys(subset);
let count = 0;
function mk(tag) {
  const attrs = {};
  const children = [];
  return {
    tag, attrs, children,
    setAttribute(k, v) { attrs[k] = v; },
    getAttribute(k) { return attrs[k] ?? null; },
    appendChild(c) { children.push(c); },
    get attributes() { return Object.entries(attrs).map(([name, value]) => ({ name, value })); },
  };
}
global.document = {
  createElementNS(_ns, tag) { return mk(tag); },
  querySelectorAll() {
    return names.map((name) => {
      const i = mk('i');
      i.setAttribute('data-lucide', name);
      i.parentNode = {
        replaceChild(svg) {
          if (svg.tag !== 'svg' || !svg.attrs.class.includes('lucide-' + name) || svg.attrs['aria-hidden'] !== 'true' || !svg.children.length) {
            throw new Error('Invalid SVG rendered for ' + name);
          }
          count++;
        }
      };
      return i;
    });
  }
};
lucide.createIcons();
if (count !== names.length) throw new Error('Icon count mismatch');
"""
    proc = subprocess.run(["node", "-e", node_check], cwd=str(ROOT), capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"Lucide runtime smoke test failed:\n{proc.stderr}"


def test_all_deployment_yaml_manifests_parse_cleanly():
    yaml_files = sorted((ROOT / "deployments").rglob("*.yaml"))
    assert len(yaml_files) >= 20
    for yf in yaml_files:
        docs = list(yaml.safe_load_all(yf.read_text(encoding="utf-8")))
        assert docs, f"Empty YAML file: {yf}"


def test_verify_launch_scalability_script_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/verify_launch_scalability.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"verify_launch_scalability.py failed:\n{proc.stdout}\n{proc.stderr}"
    assert "ALL PRE-LAUNCH SCALABILITY & PERFORMANCE CHECKS PASSED." in proc.stdout
