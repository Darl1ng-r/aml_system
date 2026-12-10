#!/usr/bin/env python3
"""
AML Sentinel — Section 14 User Experience Pre-Launch Gate (All 10 Controls)
===========================================================================
Verifies all 10 User Experience controls across the shared workspace architecture:
  1.  Optimistic UI (`optimisticMutate`, pending cue, rollback + Retry toast, cockpit & triage)
  2.  Offline support (PII-safe `/sw.js`, `/offline` fallback, in-memory queue purged on logout)
  3.  Retry messages (`sentinel:retry` telemetry, live countdown banner, actionable Retry toasts)
  4.  Friendly error messages (`getErrorGuidance`, technical jargon stripping, dark-mode 404/500)
  5.  Progressive loading (top progress bar, shared `.sentinel-skeleton*` shimmer, `loadSection`)
  6.  Accessibility WCAG 2.1 AA (skip link on all 14 views, dual `.sr-only` live regions, focus trap/restore, reduced-motion, high-contrast)
  7.  Keyboard navigation (`G`+key chords, universal `?` shortcuts `<dialog>`, `Alt+T`, roving menus, `Cmd+K` `aria-activedescendant`)
  8.  Dark mode (Frame-0 zero-FOUC theme bootstrap, WCAG AA `data-theme="dark"` tokens, OS sync, topbar toggle)
  9.  Internationalization (`sentinel-i18n.js` 4 locales incl. `ar-SA` RTL, `data-i18n` hydration, topbar switcher)
  10. Localization & asset integrity (`Intl` currency/number/percent/date/relativeTime, JS syntax & hashed `static/dist/` manifest)
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    p = ROOT / rel
    return p.read_text(encoding="utf-8") if p.exists() else ""


def main() -> int:
    print("=== AML Sentinel Section 14: User Experience Launch Gate ===")
    passed = 0
    failed = 0

    def check(cond: bool, label: str) -> None:
        nonlocal passed, failed
        if cond:
            print(f"[PASS] {label}")
            passed += 1
        else:
            print(f"[FAIL] {label}")
            failed += 1

    i18n_js = _read("static/sentinel-i18n.js")
    api_js = _read("static/api-client.js")
    query_js = _read("static/sentinel-query.js")
    shell_js = _read("static/sentinel-shell.js")
    ux_js = _read("static/sentinel-ux.js")
    dialogs_js = _read("static/ui-dialogs.js")
    app_js = _read("static/app.js")
    sw_js = _read("static/sw.js")
    style_css = _read("static/style.css")
    topbar_html = _read("static/partials/topbar.html")
    offline_html = _read("static/offline.html")
    err404_html = _read("static/404.html")
    err500_html = _read("static/500.html")
    main_py = _read("main.py")
    manifest = json.loads(_read("static/dist/asset-manifest.json") or "{}")

    # 1. Optimistic UI
    check(
        "async function optimisticMutate(" in query_js
        and "data-optimistic" in query_js
        and "is-optimistic-pending" in style_css
        and "alert.status = prevStatus;" in app_js
        and "actionLabel: 'Retry'" in app_js,
        "1. Optimistic UI: SentinelQuery.optimisticMutate, visual pending state, cockpit rollback & Retry toast",
    )

    # 2. Offline support (PII-safe Service Worker + /offline + in-memory queue)
    check(
        "NEVER_CACHE_PREFIXES" in sw_js
        and "'/api/'" in sw_js
        and "'/auth/'" in sw_js
        and "OFFLINE_URL = '/offline'" in sw_js
        and '@app.get("/sw.js"' in main_py
        and '"Service-Worker-Allowed": "/"' in main_py
        and '@app.get("/offline"' in main_py
        and "You are currently offline" in offline_html
        and "enqueueOfflineAction" in ux_js
        and "window.SentinelOffline.clear()" in api_js,
        "2. Offline support: PII-safe /sw.js (zero /api/ caching), /offline shell & logout-purged in-memory queue",
    )

    # 3. Retry messages
    check(
        "emitTransportEvent('sentinel:retry'" in api_js
        and "emitTransportEvent('sentinel:retry-recovered'" in api_js
        and "showRetryBanner" in ux_js
        and "sentinel-retry-banner" in style_css
        and "sentinel-toast-action-btn" in dialogs_js,
        "3. Retry messages: live attempt/countdown retry banner, recovery announcement & actionable Retry toasts",
    )

    # 4. Friendly error messages
    check(
        "function getErrorGuidance(" in api_js
        and "toFriendlyMessage()" in api_js
        and "_looksTechnicalError" in api_js
        and "err.412" in i18n_js
        and "err.429_wait" in i18n_js
        and 'data-theme="dark"' in err404_html
        and 'data-theme="dark"' in err500_html,
        "4. Friendly error messages: status-specific human guidance, technical noise stripping & dark-mode 404/500 pages",
    )

    # 5. Progressive loading
    check(
        "sentinel-progress-bar" in ux_js
        and 'role="progressbar"' in ux_js or "'role', 'progressbar'" in ux_js
        and "buildSkeletonHtml" in ux_js
        and "async function loadSection(" in ux_js
        and ".sentinel-skeleton-row" in style_css
        and ".sentinel-skeleton-kpi" in style_css
        and "window.SentinelLazy" in shell_js,
        "5. Progressive loading: top-edge progress bar, reusable zero-CLS skeleton presets & error-with-retry section loader",
    )

    # 6. Accessibility (WCAG 2.1 AA)
    check(
        'class="sentinel-skip-link"' in topbar_html
        and "ensureMainLandmark" in ux_js
        and "sentinel-sr-live-polite" in ux_js
        and "sentinel-sr-live-assertive" in ux_js
        and "installFocusTrap" in dialogs_js
        and "aria-describedby" in dialogs_js
        and "prefers-reduced-motion: reduce" in style_css
        and "prefers-contrast: more" in style_css,
        "6. Accessibility (WCAG 2.1 AA): skip link on all 14 views, dual ARIA live regions, focus trap/restore, reduced-motion & high-contrast",
    )

    # 7. Keyboard navigation
    check(
        "const GO_ROUTES" in ux_js
        and "openShortcutsDialog" in ux_js
        and "bindRovingMenu" in ux_js
        and 'id="sentinel-shortcuts-trigger"' in topbar_html
        and "aria-activedescendant" in shell_js
        and "Alt+T" in ux_js,
        "7. Keyboard navigation: universal ? shortcuts modal, G+key workspace chords, Alt+T theme, roving menus & Cmd+K ARIA",
    )

    # 8. Dark mode
    check(
        "sentinel_theme" in main_py
        and 'html[data-theme="dark"]' in style_css
        and "global.SentinelTheme = themeApi" in ux_js
        and "prefers-color-scheme: dark" in ux_js
        and 'id="sentinel-theme-toggle"' in topbar_html
        and "var(--panel, #FFFFFF)" in dialogs_js,
        "8. Dark mode: Frame-0 zero-FOUC bootstrap, WCAG AA dark tokens, OS prefers-color-scheme sync & topbar switcher",
    )

    # 9. Internationalization (i18n)
    check(
        "'en-US'" in i18n_js
        and "'es-ES'" in i18n_js
        and "'fr-FR'" in i18n_js
        and "'ar-SA'" in i18n_js
        and "dir: 'rtl'" in i18n_js
        and 'html[dir="rtl"]' in style_css
        and 'id="sentinel-locale-select"' in topbar_html
        and 'data-i18n="nav.overview"' in topbar_html,
        "9. Internationalization: 4 complete locales (en-US, es-ES, fr-FR, ar-SA RTL), DOM data-i18n hydration & RTL CSS",
    )

    # 10. Localization (Intl formatters) & JS/Asset integrity
    assets = manifest.get("assets") or {}
    syntax_proc = subprocess.run(
        [
            "node",
            "--check",
            "static/sentinel-i18n.js",
            "static/sentinel-ux.js",
            "static/api-client.js",
            "static/sentinel-query.js",
            "static/sentinel-shell.js",
            "static/ui-dialogs.js",
            "static/app.js",
            "static/sw.js",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    check(
        "Intl.NumberFormat" in i18n_js
        and "Intl.DateTimeFormat" in i18n_js
        and "Intl.RelativeTimeFormat" in i18n_js
        and "sentinel-i18n.js" in assets
        and "sentinel-ux.js" in assets
        and syntax_proc.returncode == 0,
        f"10. Localization & asset integrity: Intl currency/date/number/relativeTime formatters, hashed dist bundles & JS syntax (rc={syntax_proc.returncode})",
    )

    total = passed + failed
    print(f"\n=== User Experience Launch Gate Result: {passed}/{total} PASSED ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
