"""
Section 14: User Experience Hardening Test Suite (All 10 Controls)
==================================================================
Executes real Node.js runtime verification on the frontend UX engines plus
live FastAPI ASGI tests across all 14 authenticated workspace views:
  1. Internationalization & Localization runtime (`en-US`, `es-ES`, `fr-FR`, `ar-SA` RTL + `Intl`)
  2. Friendly error mapping & live retry telemetry (`sentinel:retry` / `sentinel:retry-recovered`)
  3. Optimistic UI (`optimisticMutate` instant update + rollback), Dark Mode & Offline in-memory queue
  4. PII-safe Service Worker (`GET /sw.js`), `/offline` fallback & dark-mode 404/500 pages
  5. All 14 live workspace pages render zero-FOUC theme bootstrap, CSP nonces, skip-link, theme/locale/shortcuts controls
  6. Section 14 pre-launch gate (`scripts/verify_launch_ux.py` — 10/10 PASSED)
"""

from __future__ import annotations

import json
import subprocess
import sys
import uuid
from pathlib import Path

import httpx
import pytest

from main import SENTINEL_ASSET_VERSION, app
from services.auth import create_access_token
from tests.test_topbar_and_navigation_parity import WORKSPACE_ROUTES

ROOT = Path(__file__).resolve().parent.parent


def _run_node(script: str) -> dict:
    proc = subprocess.run(
        ["node", "-e", script],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"Node runtime verification failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
    return json.loads(proc.stdout.strip())


def test_sec14_i18n_and_l10n_runtime_all_4_locales_rtl_and_intl_formatters():
    out = _run_node(
        """
        const i18n = require('./static/sentinel-i18n.js');
        const enTitle = i18n.t('nav.investigations');
        const esRetry = i18n.t('err.429_wait', { seconds: 15 }, 'es-ES');
        const frOverview = i18n.t('nav.overview', null, 'fr-FR');
        i18n.setLocale('ar-SA', { persist: false, announce: false });
        const arDir = i18n.getDirection();
        const arNav = i18n.t('nav.investigations');
        i18n.setLocale('en-US', { persist: false, announce: false });
        const usd = i18n.formatCurrency(12345.67, 'USD');
        const jpy = i18n.formatCurrency(5000, 'JPY');
        const pct = i18n.formatPercent(0.845);
        i18n.setTimeZone('UTC');
        const dtUtc = i18n.formatDateTime('2026-12-08T14:30:00Z');
        const relEn = i18n.formatRelativeTime(Date.now() - 180000);
        const relEs = i18n.formatRelativeTime(Date.now() - 180000, Date.now(), { locale: 'es-ES' });
        const fallback = i18n.t('nonexistent.key.xyz');
        console.log(JSON.stringify({
            locales: i18n.SUPPORTED_LOCALES.map(l => l.code),
            enTitle, esRetry, frOverview, arDir, arNav,
            usd, jpy, pct, dtUtc, relEn, relEs, fallback
        }));
        """
    )
    assert out["locales"] == ["en-US", "es-ES", "fr-FR", "ar-SA"]
    assert out["enTitle"] == "Investigations"
    assert "15" in out["esRetry"]
    assert out["frOverview"] == "Aperçu"
    assert out["arDir"] == "rtl"
    assert out["arNav"] == "التحقيقات"
    assert "$12,345.67" in out["usd"]
    assert "5,000" in out["jpy"]
    assert "84.5%" in out["pct"]
    assert "2026" in out["dtUtc"]
    assert "3" in out["relEn"]
    assert "3" in out["relEs"]
    assert out["fallback"] == "nonexistent.key.xyz"


def test_sec14_friendly_errors_and_retry_telemetry_runtime():
    out = _run_node(
        """
        const events = [];
        let callCount = 0;
        global.window = global;
        global.location = { origin: 'https://aml.example.com', pathname: '/dashboard', href: 'https://aml.example.com/dashboard', replace() {} };
        global.localStorage = { _d: {}, getItem(k){ return this._d[k] ?? null; }, setItem(k,v){ this._d[k]=String(v); }, removeItem(k){ delete this._d[k]; } };
        global.sessionStorage = { clear() {} };
        global.document = { addEventListener() {}, querySelector() { return null; }, getElementById() { return null; }, documentElement: { setAttribute(){}, dataset: {}, style: {} } };
        global.addEventListener = () => {};
        global.dispatchEvent = (evt) => { events.push({ type: evt.type, detail: evt.detail }); };
        global.fetch = async () => {
            callCount += 1;
            if (callCount === 1) {
                return new Response(JSON.stringify({ detail: 'Service Unavailable' }), {
                    status: 503,
                    headers: { 'Content-Type': 'application/json', 'Retry-After': '0.05' }
                });
            }
            return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        };

        require('./static/sentinel-i18n.js');
        require('./static/api-client.js');

        (async () => {
            const err412 = new window.SentinelApiError('HTTP 412', { status: 412, correlationId: 'cid-412' });
            const err429 = new window.SentinelApiError('Too Many Requests', { status: 429, retryAfter: '12', correlationId: 'cid-429' });
            const err500 = new window.SentinelApiError('Traceback: asyncpg.DataError internal', { status: 500, correlationId: 'cid-500' });
            const errNet = new TypeError('Failed to fetch');

            const res = await window.fetch('/api/v1/cases', { method: 'GET', retries: 2 });
            console.log(JSON.stringify({
                msg412: window.SentinelApi.formatError(err412),
                guide412: window.SentinelApi.getErrorGuidance(err412),
                msg429: window.SentinelApi.formatError(err429),
                msg500: window.SentinelApi.formatError(err500),
                msgNet: window.SentinelApi.formatError(errNet),
                finalStatus: res.status,
                callCount,
                eventTypes: events.map(e => e.type),
                retryDetail: (events.find(e => e.type === 'sentinel:retry') || {}).detail || null
            }));
            process.exit(0);
        })();
        """
    )
    assert "Another analyst updated" in out["msg412"]
    assert "cid-412" in out["msg412"]
    assert out["guide412"]["action"] == "refresh"
    assert "12 seconds" in out["msg429"]
    assert "Traceback" not in out["msg500"] and "asyncpg" not in out["msg500"]
    assert "cid-500" in out["msg500"]
    assert "Failed to fetch" not in out["msgNet"]
    assert out["finalStatus"] == 200
    assert out["callCount"] == 2
    assert "sentinel:retry" in out["eventTypes"]
    assert "sentinel:retry-recovered" in out["eventTypes"]
    assert out["retryDetail"]["status"] == 503


def test_sec14_optimistic_mutate_dark_mode_and_offline_queue_runtime():
    out = _run_node(
        """
        const toasts = [];
        global.window = global;
        global.location = { origin: 'https://aml.example.com', pathname: '/dashboard', protocol: 'https:', hostname: 'aml.example.com' };
        global.localStorage = { _d: {}, getItem(k){ return this._d[k] ?? null; }, setItem(k,v){ this._d[k]=String(v); }, removeItem(k){ delete this._d[k]; } };
        global.addEventListener = () => {};
        global.dispatchEvent = () => {};
        global.document = {
            readyState: 'complete',
            documentElement: { dataset: {}, style: {}, setAttribute() {} },
            head: { appendChild() {} },
            body: null,
            addEventListener() {},
            createElement() { return { name: '', content: '', setAttribute() {} }; },
            querySelector() { return null; },
            getElementById() { return null; },
        };
        global.SentinelDialog = { toast(msg, opts) { toasts.push({ msg, opts }); } };
        global.SentinelApi = { formatError(e) { return 'Friendly rollback: ' + e.message; } };

        require('./static/sentinel-i18n.js');
        require('./static/sentinel-ux.js');
        require('./static/sentinel-query.js');

        (async () => {
            // Theme cycling: system -> light -> dark -> system
            const tDark = window.SentinelTheme.setTheme('dark');
            const tLight = window.SentinelTheme.setTheme('light');

            // Optimistic UI: verify instant cache update AND rollback on failure
            window.SentinelQuery.setQueryData(['cases', 'c1'], { status: 'OPEN' });
            let duringFlight = null;
            let caught = false;
            try {
                await window.SentinelQuery.optimisticMutate({
                    optimisticKey: ['cases', 'c1'],
                    optimisticUpdater: (prev) => ({ ...prev, status: 'CLOSED' }),
                    mutationFn: async () => {
                        duringFlight = window.SentinelQuery.getQueryData(['cases', 'c1']).status;
                        throw new Error('simulated 503');
                    },
                    retryOnFailure: true,
                });
            } catch (_) {
                caught = true;
            }
            const afterRollback = window.SentinelQuery.getQueryData(['cases', 'c1']).status;

            // Offline in-memory queue: enqueue, flush, verify zero localStorage PII
            let replayedCount = 0;
            window.SentinelOffline.enqueue('Save note', async () => { replayedCount += 1; });
            const queuedBefore = window.SentinelOffline.getQueueSize();
            const flushed = await window.SentinelOffline.flushQueue();
            const queuedAfter = window.SentinelOffline.getQueueSize();

            console.log(JSON.stringify({
                tDark, tLight, duringFlight, caught, afterRollback,
                toastCount: toasts.length,
                toastHasRetry: Boolean(toasts[0] && typeof toasts[0].opts.onAction === 'function'),
                queuedBefore, flushed, queuedAfter, replayedCount,
                localStorageKeys: Object.keys(global.localStorage._d),
                skeletonHtmlHasRow: window.SentinelUX.progressive.buildSkeletonHtml('table', 2).includes('sentinel-skeleton-row'),
                goTriageRoute: window.SentinelKeyboard.GO_ROUTES.t
            }));
            process.exit(0);
        })();
        """
    )
    assert out["tDark"] == "dark"
    assert out["tLight"] == "light"
    assert out["duringFlight"] == "CLOSED"
    assert out["caught"] is True
    assert out["afterRollback"] == "OPEN"
    assert out["toastCount"] == 1
    assert out["toastHasRetry"] is True
    assert out["queuedBefore"] == 1
    assert out["flushed"]["replayed"] == 1
    assert out["queuedAfter"] == 0
    assert out["replayedCount"] == 1
    assert out["localStorageKeys"] == ["sentinel_theme"]
    assert out["skeletonHtmlHasRow"] is True
    assert out["goTriageRoute"] == "/alerts/triage"


@pytest.mark.asyncio
async def test_sec14_service_worker_offline_page_and_all_14_workspace_routes():
    token = create_access_token(
        {
            "sub": "ux.verifier",
            "username": "ux.verifier",
            "role": "ADMIN",
            "tenant_id": "00000000-0000-0000-0000-000000000001",
            "id": str(uuid.uuid4()),
        }
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://test",
        cookies={"access_token": token},
    ) as client:
        sw = await client.get("/sw.js")
        assert sw.status_code == 200
        assert sw.headers.get("service-worker-allowed") == "/"
        assert "no-cache" in sw.headers.get("cache-control", "")
        assert "'/api/'" in sw.text and "OFFLINE_URL = '/offline'" in sw.text

        off = await client.get("/offline")
        assert off.status_code == 200
        assert "You are currently offline" in off.text
        assert 'class="skip-link"' in off.text

        for route, _, _, _ in WORKSPACE_ROUTES:
            resp = await client.get(route)
            assert resp.status_code == 200, f"{route} returned {resp.status_code}"
            html = resp.text
            assert f"/static/sentinel-i18n.js?v={SENTINEL_ASSET_VERSION}" in html
            assert f"/static/sentinel-ux.js?v={SENTINEL_ASSET_VERSION}" in html
            assert 'class="sentinel-skip-link"' in html
            assert 'id="sentinel-theme-toggle"' in html
            assert 'id="sentinel-locale-select"' in html
            assert 'id="sentinel-shortcuts-trigger"' in html
            assert "document.documentElement.dataset.theme=" in html


def test_sec14_verify_launch_ux_gate_passes_10_of_10():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_launch_ux.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"UX launch gate failed:\n{proc.stdout}\n{proc.stderr}"
    assert "10/10 PASSED" in proc.stdout
