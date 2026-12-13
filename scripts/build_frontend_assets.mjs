#!/usr/bin/env node
/**
 * AML Sentinel — Production Frontend Asset Pipeline
 * =================================================
 * 1. Tree-shakes Lucide icons from `scripts/lucide-icons-subset.json` (verified
 *    against every `data-lucide` usage across `static/`) into a ~10 KB UMD
 *    drop-in at `static/lucide.min.js` (down from 424 KB full 2,077-icon bundle).
 * 2. Minifies all first-party JS & CSS files with esbuild into content-hashed
 *    immutable bundles under `static/dist/<name>.<sha256_8>.min.{js,css}`.
 * 3. Emits `static/dist/asset-manifest.json` consumed by `main.py` for
 *    content-hashed immutable CDN caching (`max-age=31536000, immutable`).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import * as esbuild from "esbuild";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");
const STATIC_DIR = path.join(ROOT, "static");
const DIST_DIR = path.join(STATIC_DIR, "dist");
const LUCIDE_SUBSET_PATH = path.join(ROOT, "scripts", "lucide-icons-subset.json");

const MANAGED_ASSETS = [
  "app.js",
  "sentinel-i18n.js",
  "api-client.js",
  "sentinel-query.js",
  "sentinel-shell.js",
  "sentinel-ux.js",
  "enterprise-admin.js",
  "ui-dialogs.js",
  "landing.js",
  "login.js",
  "lucide.min.js",
  "style.css",
  "landing.css",
  "login.css",
  "fonts/fonts.css",
];

function toPascalCase(str) {
  let out = "";
  let upper = false;
  for (const ch of str) {
    if (ch === "-" || ch === "_" || ch <= " ") {
      upper = out.length > 0;
      continue;
    }
    if (out.length === 0) {
      out += ch.toUpperCase();
    } else {
      out += upper ? ch.toUpperCase() : ch;
    }
    upper = false;
  }
  return out;
}

function collectUsedLucideIcons() {
  const used = new Set();
  const reAttr = /data-lucide=["']([a-z0-9-]+)["']/g;
  const reTemplate = /data-lucide=["']\$\{[^}]+\}["']/g;

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "dist" || entry.name === "fonts" || entry.name === "images") {
          continue;
        }
        walk(full);
      } else if (/\.(html|js)$/.test(entry.name) && entry.name !== "lucide.min.js") {
        const text = fs.readFileSync(full, "utf8");
        let m;
        while ((m = reAttr.exec(text)) !== null) {
          used.add(m[1]);
        }
        while ((m = reTemplate.exec(text)) !== null) {
          const inner = m[0].match(/["']([a-z][a-z0-9-]*)["']/g) || [];
          for (const lit of inner) {
            const val = lit.slice(1, -1);
            if (val !== "data-lucide") used.add(val);
          }
        }
      }
    }
  }

  walk(STATIC_DIR);
  return [...used].sort((a, b) => a.localeCompare(b));
}

async function buildTreeShakenLucide() {
  if (!fs.existsSync(LUCIDE_SUBSET_PATH)) {
    throw new Error(`Missing icon subset manifest: ${LUCIDE_SUBSET_PATH}`);
  }
  const subset = JSON.parse(fs.readFileSync(LUCIDE_SUBSET_PATH, "utf8"));
  const usedIcons = collectUsedLucideIcons();
  const missing = usedIcons.filter((name) => !(name in subset));
  if (missing.length > 0) {
    throw new Error(
      `Lucide icon subset missing icons referenced in static/: ${missing.join(", ")}. ` +
        `Add their definitions to scripts/lucide-icons-subset.json.`
    );
  }

  const pascalIcons = {};
  for (const [kebabName, svgChildren] of Object.entries(subset)) {
    pascalIcons[toPascalCase(kebabName)] = svgChildren;
  }

  const runtimeSource = String.raw`
/**
 * @license lucide v1.44.0 (tree-shaken ${Object.keys(subset).length}-icon AML Sentinel subset) - ISC
 */
(function (root, factory) {
  if (typeof exports === "object" && typeof module !== "undefined") {
    factory(exports);
  } else if (typeof define === "function" && define.amd) {
    define(["exports"], factory);
  } else {
    root = typeof globalThis !== "undefined" ? globalThis : root || self;
    factory((root.lucide = {}));
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function (exports) {
  "use strict";

  const DEFAULT_ATTRS = {
    xmlns: "http://www.w3.org/2000/svg",
    width: 24,
    height: 24,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 2,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
  };

  const ICONS = ${JSON.stringify(pascalIcons)};

  function createSvgNode([tag, attrs, children]) {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {
      for (const key of Object.keys(attrs)) {
        el.setAttribute(key, String(attrs[key]));
      }
    }
    if (children && children.length) {
      for (const child of children) {
        el.appendChild(createSvgNode(child));
      }
    }
    return el;
  }

  function createElement(iconNode, customAttrs = {}) {
    return createSvgNode(["svg", { ...DEFAULT_ATTRS, ...customAttrs }, iconNode]);
  }

  function toPascal(str) {
    let out = "";
    let upper = false;
    for (const ch of String(str || "")) {
      if (ch === "-" || ch === "_" || ch <= " ") {
        upper = out.length > 0;
        continue;
      }
      out += out.length === 0 ? ch.toUpperCase() : upper ? ch.toUpperCase() : ch;
      upper = false;
    }
    return out;
  }

  function hasA11yAttr(attrs) {
    for (const key in attrs) {
      if (key.startsWith("aria-") || key === "role" || key === "title") return true;
    }
    return false;
  }

  function splitClasses(obj) {
    if (!obj || !obj.class) return [];
    if (Array.isArray(obj.class)) return obj.class;
    return typeof obj.class === "string" ? obj.class.split(/\s+/) : [];
  }

  function combineClasses(...parts) {
    const seen = new Set();
    const out = [];
    for (const p of parts) {
      if (!p) continue;
      const trimmed = String(p).trim();
      if (trimmed && !seen.has(trimmed)) {
        seen.add(trimmed);
        out.push(trimmed);
      }
    }
    return out.join(" ");
  }

  function replaceElement(el, { nameAttr, icons, attrs }) {
    const name = el.getAttribute(nameAttr);
    if (name == null) return;
    const iconNode = icons[toPascal(name)] || icons[name];
    if (!iconNode) return;

    const existingAttrs = {};
    for (const attr of Array.from(el.attributes || [])) {
      if (attr.name !== nameAttr) {
        existingAttrs[attr.name] = attr.value;
      }
    }
    const a11yAttrs = hasA11yAttr(existingAttrs) ? {} : { "aria-hidden": "true" };
    const mergedAttrs = {
      ...DEFAULT_ATTRS,
      "data-lucide-rendered": name,
      ...a11yAttrs,
      ...attrs,
      ...existingAttrs,
    };
    const cls = combineClasses(
      "lucide",
      "lucide-" + name,
      ...splitClasses(existingAttrs),
      ...splitClasses(attrs)
    );
    if (cls) mergedAttrs.class = cls;

    const svgEl = createElement(iconNode, mergedAttrs);
    if (el.parentNode) {
      el.parentNode.replaceChild(svgEl, el);
    }
    return svgEl;
  }

  function createIcons({
    icons = ICONS,
    nameAttr = "data-lucide",
    attrs = {},
    root = typeof document !== "undefined" ? document : null,
  } = {}) {
    if (!root || typeof root.querySelectorAll !== "function") return;
    const elements = Array.from(root.querySelectorAll("[" + nameAttr + "]"));
    for (const el of elements) {
      replaceElement(el, { nameAttr, icons, attrs });
    }
  }

  exports.createElement = createElement;
  exports.createIcons = createIcons;
  exports.icons = ICONS;
});
`;

  const result = await esbuild.transform(runtimeSource, {
    loader: "js",
    minify: true,
    target: ["es2020"],
    legalComments: "inline",
  });

  const outPath = path.join(STATIC_DIR, "lucide.min.js");
  fs.writeFileSync(outPath, result.code, "utf8");
  return {
    iconCount: Object.keys(subset).length,
    usedCount: usedIcons.length,
    bytes: Buffer.byteLength(result.code, "utf8"),
  };
}

async function buildMinifiedDist() {
  fs.rmSync(DIST_DIR, { recursive: true, force: true });
  fs.mkdirSync(DIST_DIR, { recursive: true });

  const manifestAssets = {};
  const combinedHash = crypto.createHash("sha256");
  let totalRawBytes = 0;
  let totalMinBytes = 0;

  const existingAssets = MANAGED_ASSETS.filter((relPath) =>
    fs.existsSync(path.join(STATIC_DIR, relPath))
  );
  const transformedEntries = await Promise.all(
    existingAssets.map(async (relPath) => {
      const srcPath = path.join(STATIC_DIR, relPath);
      const rawText = fs.readFileSync(srcPath, "utf8");
      const rawBytes = Buffer.byteLength(rawText, "utf8");
      const ext = path.extname(relPath).toLowerCase();
      const loader = ext === ".css" ? "css" : "js";
      const transformed = await esbuild.transform(rawText, {
        loader,
        minify: true,
        target: loader === "js" ? ["es2020", "chrome100", "firefox100", "safari15"] : ["chrome100", "firefox100", "safari15"],
        legalComments: "none",
      });
      return { relPath, rawBytes, ext, minText: transformed.code };
    })
  );

  for (const { relPath, rawBytes, ext, minText } of transformedEntries) {
    const minBytes = Buffer.byteLength(minText, "utf8");
    const sha256 = crypto.createHash("sha256").update(minText, "utf8").digest("hex");
    const shortHash = sha256.slice(0, 8);
    combinedHash.update(`${relPath}:${sha256}\n`);

    const baseStem = relPath.replaceAll("/", "-").replace(/\.min\.(js|css)$/i, "").replace(/\.(js|css)$/i, "");
    const distFilename = `${baseStem}.${shortHash}.min${ext}`;
    const distRelPath = `dist/${distFilename}`;
    const distAbsPath = path.join(DIST_DIR, distFilename);
    const minBuf = Buffer.from(minText, "utf8");
    fs.writeFileSync(distAbsPath, minBuf);

    // Precompress static bundles at build time (Brotli quality 11 + GZip level 9)
    // so origin/CDN serves zero-CPU precompressed bytes with Content-Encoding: br|gzip.
    const brBuf = zlib.brotliCompressSync(minBuf, {
      params: {
        [zlib.constants.BROTLI_PARAM_MODE]: zlib.constants.BROTLI_MODE_TEXT,
        [zlib.constants.BROTLI_PARAM_QUALITY]: 11,
      },
    });
    const gzBuf = zlib.gzipSync(minBuf, { level: 9 });
    fs.writeFileSync(`${distAbsPath}.br`, brBuf);
    fs.writeFileSync(`${distAbsPath}.gz`, gzBuf);

    totalRawBytes += rawBytes;
    totalMinBytes += minBytes;

    manifestAssets[relPath] = {
      dist: distRelPath,
      url: `/static/${distRelPath}`,
      hash: shortHash,
      sha256,
      raw_bytes: rawBytes,
      min_bytes: minBytes,
      brotli_bytes: brBuf.length,
      gzip_bytes: gzBuf.length,
    };
  }

  const buildHash = combinedHash.digest("hex").slice(0, 12);
  const manifest = {
    version: 1,
    build_hash: `v-${buildHash}`,
    total_raw_bytes: totalRawBytes,
    total_min_bytes: totalMinBytes,
    saved_bytes: totalRawBytes - totalMinBytes,
    assets: manifestAssets,
  };

  fs.writeFileSync(
    path.join(DIST_DIR, "asset-manifest.json"),
    JSON.stringify(manifest, null, 2) + "\n",
    "utf8"
  );

  return manifest;
}

async function main() {
  const lucideStats = await buildTreeShakenLucide();
  const manifest = await buildMinifiedDist();
  const pctSaved = manifest.total_raw_bytes
    ? ((manifest.saved_bytes / manifest.total_raw_bytes) * 100).toFixed(1)
    : "0.0";

  console.log(
    `[assets] Lucide tree-shaken: ${lucideStats.iconCount} icons (${lucideStats.usedCount} statically detected), ${lucideStats.bytes} bytes`
  );
  console.log(
    `[assets] Built ${Object.keys(manifest.assets).length} hashed bundles (${manifest.build_hash}): ` +
      `${manifest.total_raw_bytes} B -> ${manifest.total_min_bytes} B (-${pctSaved}%)`
  );
}

try {
  await main();
} catch (err) {
  console.error("[assets] Build failed:", err);
  process.exit(1);
}
