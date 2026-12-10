/**
 * AML Sentinel — Unified User Experience, Accessibility, Theme, Keyboard & Offline Engine
 * ========================================================================================
 * Auto-loaded across all 14 workspace pages via shared head composition (`main.py`):
 *  1. Dark Mode (`window.SentinelTheme`): light / dark / system with zero-FOUC sync & WCAG AA tokens
 *  2. Accessibility (`window.SentinelUX`): dual `.sr-only` ARIA live regions, skip-to-main landmark
 *     guarantee, high-contrast & reduced-motion compliance
 *  3. Progressive Loading (`window.SentinelUX.progressive`): slim top-edge progress bar + reusable
 *     skeleton presets (`table`, `cards`, `kpi`, `detail`) + error-with-retry section loader
 *  4. Keyboard Navigation (`window.SentinelKeyboard`): universal `?` shortcuts `<dialog>`, Gmail-style
 *     `G + <key>` go-to-view chords, `Alt+T` theme toggle, roving arrow-key menu navigation & Escape
 *  5. Offline Support & Retry Messages (`window.SentinelOffline`): live retry attempt/countdown banner
 *     bound to `sentinel:retry`, PII-safe Service Worker (`/sw.js`) registration, and in-memory
 *     idempotent offline queue (purged on logout; zero PII persisted to localStorage)
 */
(function (global) {
    'use strict';

    if (global.SentinelUX) return;

    const THEME_STORAGE_KEY = 'sentinel_theme';
    const THEME_MODES = ['light', 'dark', 'system'];
    const MAX_OFFLINE_QUEUE = 25;

    function tr(key, params, fallback) {
        if (global.SentinelI18n && typeof global.SentinelI18n.t === 'function') {
            const val = global.SentinelI18n.t(key, params);
            if (val && val !== key) return val;
        }
        if (!params) return fallback;
        return String(fallback).replace(/\{([a-zA-Z0-9_]+)\}/g, (m, k) => (k in params ? String(params[k]) : m));
    }

    function esc(v) {
        return typeof global.escapeHtml === 'function'
            ? global.escapeHtml(v)
            : String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    // ── 1. Screen Reader Live Announcer (WCAG 4.1.3 Status Messages) ──────────
    function ensureLiveRegion(priority) {
        if (typeof document === 'undefined' || !document.body) return null;
        const isAssertive = priority === 'assertive';
        const id = isAssertive ? 'sentinel-sr-live-assertive' : 'sentinel-sr-live-polite';
        let el = document.getElementById(id);
        if (!el) {
            el = document.createElement('div');
            el.id = id;
            el.className = 'sr-only';
            el.setAttribute('role', isAssertive ? 'alert' : 'status');
            el.setAttribute('aria-live', isAssertive ? 'assertive' : 'polite');
            el.setAttribute('aria-atomic', 'true');
            document.body.appendChild(el);
        }
        return el;
    }

    function announce(message, priority = 'polite') {
        const region = ensureLiveRegion(priority);
        if (!region) return;
        region.textContent = '';
        const text = String(message || '').trim();
        if (!text) return;
        if (typeof global.requestAnimationFrame === 'function') {
            global.requestAnimationFrame(() => { region.textContent = text; });
        } else {
            region.textContent = text;
        }
    }

    // ── 2. Dark Mode Engine (`window.SentinelTheme`) ──────────────────────────
    function prefersDarkOS() {
        return typeof global.matchMedia === 'function'
            && global.matchMedia('(prefers-color-scheme: dark)').matches;
    }

    function getStoredThemeMode() {
        try {
            const raw = global.localStorage ? global.localStorage.getItem(THEME_STORAGE_KEY) : null;
            if (THEME_MODES.includes(raw)) return raw;
        } catch (_) { /* ignore */ }
        return 'system';
    }

    let currentThemeMode = getStoredThemeMode();

    function resolveEffectiveTheme(mode) {
        const m = THEME_MODES.includes(mode) ? mode : currentThemeMode;
        if (m === 'dark' || m === 'light') return m;
        return prefersDarkOS() ? 'dark' : 'light';
    }

    function updateThemeMeta(effective) {
        if (typeof document === 'undefined' || !document.head) return;
        let meta = document.querySelector('meta[name="theme-color"]');
        if (!meta) {
            meta = document.createElement('meta');
            meta.name = 'theme-color';
            document.head.appendChild(meta);
        }
        meta.content = effective === 'dark' ? '#0D0F12' : '#141517';
    }

    function syncThemeButton() {
        if (typeof document === 'undefined') return;
        const btn = document.getElementById('sentinel-theme-toggle');
        if (!btn) return;
        const effective = resolveEffectiveTheme(currentThemeMode);
        const modeLabel = tr(`theme.${currentThemeMode}`, null, currentThemeMode);
        const label = tr('a11y.theme_toggle', { mode: modeLabel }, `Switch color theme (${modeLabel})`);
        btn.setAttribute('aria-label', label);
        btn.setAttribute('title', `${label} (Alt+T)`);
        btn.setAttribute('aria-pressed', effective === 'dark' ? 'true' : 'false');
        btn.dataset.themeMode = currentThemeMode;
        btn.dataset.effectiveTheme = effective;
        const sun = btn.querySelector('.sentinel-theme-icon-sun');
        const moon = btn.querySelector('.sentinel-theme-icon-moon');
        if (sun && moon) {
            sun.style.display = effective === 'dark' ? 'inline-block' : 'none';
            moon.style.display = effective === 'dark' ? 'none' : 'inline-block';
        }
    }

    function applyTheme(mode, { persist = true, announceChange = false } = {}) {
        const normalized = THEME_MODES.includes(mode) ? mode : 'system';
        currentThemeMode = normalized;
        const effective = resolveEffectiveTheme(normalized);
        if (persist) {
            try {
                if (global.localStorage) global.localStorage.setItem(THEME_STORAGE_KEY, normalized);
            } catch (_) { /* ignore */ }
        }
        if (typeof document !== 'undefined' && document.documentElement) {
            document.documentElement.dataset.theme = effective;
            document.documentElement.dataset.themeMode = normalized;
            document.documentElement.style.colorScheme = effective;
        }
        updateThemeMeta(effective);
        syncThemeButton();
        if (typeof global.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
            global.dispatchEvent(new CustomEvent('sentinel:theme-change', {
                detail: { mode: normalized, effective }
            }));
        }
        if (announceChange) {
            const modeLabel = tr(`theme.${normalized}`, null, normalized);
            announce(tr('theme.switched', { mode: modeLabel }, `Theme set to ${modeLabel}.`), 'polite');
        }
        return effective;
    }

    function cycleTheme() {
        const idx = THEME_MODES.indexOf(currentThemeMode);
        const next = THEME_MODES[(idx + 1) % THEME_MODES.length];
        return applyTheme(next, { persist: true, announceChange: true });
    }

    // Apply immediately on script load and listen to OS / cross-tab changes
    applyTheme(currentThemeMode, { persist: false, announceChange: false });
    if (typeof global.matchMedia === 'function') {
        const mq = global.matchMedia('(prefers-color-scheme: dark)');
        const onOsChange = () => {
            if (currentThemeMode === 'system') applyTheme('system', { persist: false, announceChange: false });
        };
        if (typeof mq.addEventListener === 'function') mq.addEventListener('change', onOsChange);
        else if (typeof mq.addListener === 'function') mq.addListener(onOsChange);
    }
    if (typeof global.addEventListener === 'function') {
        global.addEventListener('storage', (e) => {
            if (e && e.key === THEME_STORAGE_KEY && THEME_MODES.includes(e.newValue)) {
                applyTheme(e.newValue, { persist: false, announceChange: false });
            }
        });
    }

    // ── 3. Progressive Loading (Top Progress Bar + Reusable Skeletons) ────────
    let activeRequestCount = 0;
    let progressTimer = null;

    function ensureProgressBar() {
        if (typeof document === 'undefined' || !document.body) return null;
        let bar = document.getElementById('sentinel-progress-bar');
        if (!bar) {
            bar = document.createElement('div');
            bar.id = 'sentinel-progress-bar';
            bar.className = 'sentinel-progress-bar';
            bar.setAttribute('role', 'progressbar');
            bar.setAttribute('aria-label', tr('a11y.loading', null, 'Loading workspace data…'));
            bar.setAttribute('aria-valuemin', '0');
            bar.setAttribute('aria-valuemax', '100');
            bar.setAttribute('aria-hidden', 'true');
            document.body.appendChild(bar);
        }
        return bar;
    }

    function startProgress() {
        activeRequestCount += 1;
        if (progressTimer) return;
        progressTimer = global.setTimeout(() => {
            progressTimer = null;
            if (activeRequestCount <= 0) return;
            const bar = ensureProgressBar();
            if (bar) {
                bar.classList.add('active');
                bar.setAttribute('aria-hidden', 'false');
            }
        }, 140);
    }

    function finishProgress() {
        activeRequestCount = Math.max(0, activeRequestCount - 1);
        if (activeRequestCount > 0) return;
        if (progressTimer) {
            global.clearTimeout(progressTimer);
            progressTimer = null;
        }
        const bar = document.getElementById('sentinel-progress-bar');
        if (bar) {
            bar.classList.remove('active');
            bar.setAttribute('aria-hidden', 'true');
        }
    }

    function buildSkeletonHtml(preset = 'cards', count = 3) {
        const n = Math.max(1, Math.min(12, Number(count) || 3));
        if (preset === 'table') {
            return Array.from({ length: n }).map(() => (
                '<div class="sentinel-skeleton-row" aria-hidden="true">'
                + '<span class="sentinel-skeleton sentinel-skeleton-cell" style="width:16%"></span>'
                + '<span class="sentinel-skeleton sentinel-skeleton-cell" style="width:30%"></span>'
                + '<span class="sentinel-skeleton sentinel-skeleton-cell" style="width:20%"></span>'
                + '<span class="sentinel-skeleton sentinel-skeleton-cell" style="width:14%"></span>'
                + '<span class="sentinel-skeleton sentinel-skeleton-cell" style="width:12%"></span>'
                + '</div>'
            )).join('');
        }
        if (preset === 'kpi') {
            return '<div class="sentinel-skeleton-grid" aria-hidden="true">' + Array.from({ length: n }).map(() => (
                '<div class="sentinel-skeleton-kpi">'
                + '<div class="sentinel-skeleton sentinel-skeleton-text" style="width:45%;height:11px;"></div>'
                + '<div class="sentinel-skeleton sentinel-skeleton-text" style="width:68%;height:26px;margin-top:10px;"></div>'
                + '<div class="sentinel-skeleton sentinel-skeleton-text" style="width:55%;height:10px;margin-top:8px;"></div>'
                + '</div>'
            )).join('') + '</div>';
        }
        if (preset === 'detail') {
            return '<div class="sentinel-skeleton-card" aria-hidden="true">'
                + '<div class="sentinel-skeleton sentinel-skeleton-text" style="width:42%;height:18px;"></div>'
                + '<div class="sentinel-skeleton sentinel-skeleton-text" style="width:88%;height:12px;margin-top:14px;"></div>'
                + '<div class="sentinel-skeleton sentinel-skeleton-text" style="width:76%;height:12px;margin-top:8px;"></div>'
                + '<div class="sentinel-skeleton sentinel-skeleton-text" style="width:64%;height:12px;margin-top:8px;"></div>'
                + '</div>';
        }
        return Array.from({ length: n }).map(() => (
            '<div class="sentinel-skeleton-card" aria-hidden="true">'
            + '<div class="sentinel-skeleton sentinel-skeleton-text" style="width:52%;height:14px;"></div>'
            + '<div class="sentinel-skeleton sentinel-skeleton-text" style="width:85%;height:11px;margin-top:10px;"></div>'
            + '</div>'
        )).join('');
    }

    function renderSkeleton(container, preset = 'cards', count = 3) {
        if (!container) return;
        container.setAttribute('aria-busy', 'true');
        container.innerHTML = buildSkeletonHtml(preset, count);
    }

    async function loadSection(container, loaderFn, opts = {}) {
        if (!container || typeof loaderFn !== 'function') return null;
        const preset = opts.preset || 'cards';
        const count = opts.count || 3;
        renderSkeleton(container, preset, count);
        try {
            const data = await loaderFn();
            container.setAttribute('aria-busy', 'false');
            if (typeof opts.onRender === 'function') {
                opts.onRender(data, container);
            }
            return data;
        } catch (err) {
            container.setAttribute('aria-busy', 'false');
            const friendly = global.SentinelApi && typeof global.SentinelApi.formatError === 'function'
                ? global.SentinelApi.formatError(err)
                : tr('err.generic', null, 'Something went wrong while completing your request.');
            container.innerHTML = '';
            const card = document.createElement('div');
            card.className = 'sentinel-error-card';
            card.setAttribute('role', 'alert');
            const p = document.createElement('p');
            p.textContent = friendly;
            const retryBtn = document.createElement('button');
            retryBtn.type = 'button';
            retryBtn.className = 'sentinel-btn sentinel-btn-secondary';
            retryBtn.textContent = tr('err.try_again', null, 'Retry');
            retryBtn.addEventListener('click', () => { void loadSection(container, loaderFn, opts); });
            card.appendChild(p);
            card.appendChild(retryBtn);
            container.appendChild(card);
            return null;
        }
    }

    // ── 4. Offline Support, Service Worker & Live Retry Banner ────────────────
    const offlineQueue = [];
    let retryBanner = null;
    let retryCountdownTimer = null;

    function ensureRetryBanner() {
        if (typeof document === 'undefined' || !document.body) return null;
        if (retryBanner && document.contains(retryBanner)) return retryBanner;
        retryBanner = document.createElement('div');
        retryBanner.id = 'sentinel-retry-banner';
        retryBanner.className = 'sentinel-retry-banner';
        retryBanner.setAttribute('role', 'status');
        retryBanner.setAttribute('aria-live', 'polite');
        retryBanner.innerHTML = `
            <span class="sentinel-retry-dot" aria-hidden="true"></span>
            <span id="sentinel-retry-text"></span>
            <button type="button" id="sentinel-retry-sync-btn" class="sentinel-retry-btn" style="display:none;"></button>
            <button type="button" id="sentinel-retry-dismiss-btn" class="sentinel-retry-close" aria-label="${esc(tr('a11y.dismiss', null, 'Dismiss'))}">×</button>
        `;
        retryBanner.querySelector('#sentinel-retry-dismiss-btn').addEventListener('click', hideRetryBanner);
        retryBanner.querySelector('#sentinel-retry-sync-btn').addEventListener('click', () => { void flushOfflineQueue(); });
        document.body.appendChild(retryBanner);
        return retryBanner;
    }

    function hideRetryBanner() {
        if (retryCountdownTimer) {
            global.clearInterval(retryCountdownTimer);
            retryCountdownTimer = null;
        }
        if (retryBanner) {
            retryBanner.classList.remove('visible', 'is-offline', 'is-recovered');
        }
    }

    function showRetryBanner(detail) {
        const banner = ensureRetryBanner();
        if (!banner) return;
        if (retryCountdownTimer) {
            global.clearInterval(retryCountdownTimer);
            retryCountdownTimer = null;
        }
        const textEl = banner.querySelector('#sentinel-retry-text');
        const syncBtn = banner.querySelector('#sentinel-retry-sync-btn');
        if (syncBtn) syncBtn.style.display = 'none';
        banner.classList.remove('is-offline', 'is-recovered');
        banner.classList.add('visible');

        const startedAt = Date.now();
        const totalWait = Math.max(200, Number(detail.waitMs) || 1000);
        const renderText = () => {
            const remSec = Math.max(0.1, (totalWait - (Date.now() - startedAt)) / 1000).toFixed(1);
            if (textEl) {
                textEl.textContent = tr(
                    'net.retrying',
                    {
                        reason: detail.reason || 'network',
                        attempt: detail.attempt || 1,
                        max: detail.maxRetries || 2,
                        seconds: remSec,
                    },
                    `Temporary service delay (${detail.reason || 'network'}). Retrying attempt ${detail.attempt || 1} of ${detail.maxRetries || 2} in ${remSec}s…`
                );
            }
        };
        renderText();
        retryCountdownTimer = global.setInterval(() => {
            if (Date.now() - startedAt >= totalWait) {
                global.clearInterval(retryCountdownTimer);
                retryCountdownTimer = null;
                return;
            }
            renderText();
        }, 250);
    }

    function showOfflineBanner() {
        const banner = ensureRetryBanner();
        if (!banner) return;
        if (retryCountdownTimer) {
            global.clearInterval(retryCountdownTimer);
            retryCountdownTimer = null;
        }
        const textEl = banner.querySelector('#sentinel-retry-text');
        const syncBtn = banner.querySelector('#sentinel-retry-sync-btn');
        banner.classList.remove('is-recovered');
        banner.classList.add('visible', 'is-offline');
        if (textEl) {
            textEl.textContent = offlineQueue.length > 0
                ? tr('net.offline_queued', { count: offlineQueue.length }, `You are offline — ${offlineQueue.length} pending action(s) will sync automatically when reconnected.`)
                : tr('net.offline_banner', null, 'You are offline — showing last loaded compliance view.');
        }
        if (syncBtn) {
            syncBtn.style.display = offlineQueue.length > 0 ? 'inline-flex' : 'none';
            syncBtn.textContent = tr('net.replay_queue', null, 'Sync Now');
        }
    }

    function enqueueOfflineAction(label, fn) {
        if (typeof fn !== 'function') return 0;
        if (offlineQueue.length >= MAX_OFFLINE_QUEUE) {
            offlineQueue.shift();
        }
        offlineQueue.push({
            id: `off-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
            label: String(label || 'Pending action'),
            fn,
            enqueuedAt: Date.now(),
        });
        showOfflineBanner();
        return offlineQueue.length;
    }

    async function flushOfflineQueue() {
        if (typeof navigator !== 'undefined' && navigator.onLine === false) return { replayed: 0, remaining: offlineQueue.length };
        let replayed = 0;
        while (offlineQueue.length > 0) {
            const item = offlineQueue[0];
            try {
                await item.fn();
                offlineQueue.shift();
                replayed += 1;
            } catch (_) {
                break;
            }
        }
        if (offlineQueue.length === 0) {
            hideRetryBanner();
            if (replayed > 0) {
                announce(tr('net.online_restored', null, 'Connection restored. Refreshing live compliance state.'), 'polite');
            }
        } else {
            showOfflineBanner();
        }
        return { replayed, remaining: offlineQueue.length };
    }

    function clearOfflineQueue() {
        offlineQueue.length = 0;
        hideRetryBanner();
    }

    function registerServiceWorker() {
        if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return;
        const isLocal = global.location && (global.location.hostname === 'localhost' || global.location.hostname === '127.0.0.1');
        const isSecure = global.location && (global.location.protocol === 'https:' || isLocal);
        if (!isSecure) return;
        navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch((err) => {
            console.debug('Service Worker registration skipped:', err);
        });
    }

    // ── 5. Universal Keyboard Navigation & Shortcuts Dialog ───────────────────
    const GO_ROUTES = {
        o: '/dashboard/executive',
        t: '/alerts/triage',
        i: '/dashboard',
        n: '/network',
        c: '/customers',
        s: '/sar/queue',
        e: '/sar/editor',
        u: '/compliance/ops',
        a: '/audit/logs',
        h: '/admin/health',
    };

    let chordArmed = false;
    let chordTimer = null;
    let shortcutsDialog = null;

    function isEditableTarget(el) {
        if (!el) return false;
        const tag = (el.tagName || '').toLowerCase();
        if (tag === 'input' || tag === 'textarea' || tag === 'select') return true;
        if (el.isContentEditable) return true;
        return false;
    }

    function openShortcutsDialog() {
        if (typeof document === 'undefined' || !document.body) return;
        const opener = document.activeElement && typeof document.activeElement.focus === 'function' ? document.activeElement : null;
        if (!shortcutsDialog) {
            shortcutsDialog = document.createElement('dialog');
            shortcutsDialog.id = 'sentinel-kbd-dialog';
            shortcutsDialog.className = 'sentinel-dialog sentinel-kbd-dialog';
            shortcutsDialog.setAttribute('aria-modal', 'true');
            shortcutsDialog.setAttribute('aria-labelledby', 'sentinel-kbd-title');
            shortcutsDialog.addEventListener('click', (e) => {
                if (e.target === shortcutsDialog) shortcutsDialog.close();
            });
            document.body.appendChild(shortcutsDialog);
        }

        shortcutsDialog.innerHTML = `
            <div class="sentinel-dialog-head">
                <div>
                    <h2 id="sentinel-kbd-title" class="sentinel-dialog-title">${esc(tr('kbd.title', null, 'Keyboard Shortcuts'))}</h2>
                    <div class="sentinel-kbd-sub">${esc(tr('kbd.subtitle', null, 'Navigate AML Sentinel rapidly without leaving the keyboard.'))}</div>
                </div>
                <button type="button" id="sentinel-kbd-close" class="sentinel-btn sentinel-btn-secondary" aria-label="${esc(tr('a11y.close', null, 'Close'))}">ESC</button>
            </div>
            <div class="sentinel-dialog-body sentinel-kbd-grid">
                <div>
                    <div class="sentinel-kbd-cat">${esc(tr('kbd.cat_global', null, 'Global Controls'))}</div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.open_cmdk', null, 'Open Global Command Palette'))}</span><kbd>⌘K / Ctrl+K</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.open_help', null, 'Show Keyboard Shortcuts'))}</span><kbd>?</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.toggle_theme', null, 'Cycle Light / Dark / System Theme'))}</span><kbd>Alt+T</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.close_dialog', null, 'Close active modal, menu, or popover'))}</span><kbd>Esc</kbd></div>
                </div>
                <div>
                    <div class="sentinel-kbd-cat">${esc(tr('kbd.cat_nav', null, 'Go To Workspace (Press G then key)'))}</div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.go_overview', null, 'Executive Overview'))}</span><kbd>G O</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.go_triage', null, 'Alert Triage Queue'))}</span><kbd>G T</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.go_investigations', null, 'Investigations Cockpit'))}</span><kbd>G I</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.go_network', null, 'Network Graph Explorer'))}</span><kbd>G N</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.go_customers', null, 'Customer 360 Dossier'))}</span><kbd>G C</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.go_sar_queue', null, 'SAR Filing Queue'))}</span><kbd>G S</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.go_audit', null, 'Immutable Audit Vault'))}</span><kbd>G A</kbd></div>
                    <div class="sentinel-kbd-row"><span>${esc(tr('kbd.go_health', null, 'System Health'))}</span><kbd>G H</kbd></div>
                </div>
            </div>
        `;
        const closeBtn = shortcutsDialog.querySelector('#sentinel-kbd-close');
        const restoreFocus = () => {
            if (opener && document.contains(opener)) {
                try { opener.focus(); } catch (_) { /* ignore */ }
            }
        };
        shortcutsDialog.onclose = restoreFocus;
        closeBtn.addEventListener('click', () => shortcutsDialog.close());

        if (!shortcutsDialog.open) {
            if (typeof shortcutsDialog.showModal === 'function') shortcutsDialog.showModal();
            else shortcutsDialog.setAttribute('open', 'open');
        }
        closeBtn.focus();
    }

    function handleChordKey(keyLower) {
        const targetUrl = GO_ROUTES[keyLower];
        if (!targetUrl) return false;
        if (global.location && global.location.pathname !== targetUrl) {
            global.location.href = targetUrl;
        }
        return true;
    }

    function bindRovingMenu(menuEl) {
        if (!menuEl || menuEl.dataset.rovingBound === '1') return;
        menuEl.dataset.rovingBound = '1';
        menuEl.addEventListener('keydown', (e) => {
            if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
            const items = Array.from(menuEl.querySelectorAll('a[href], button:not([disabled])'))
                .filter((el) => el.style.display !== 'none' && el.offsetParent !== null);
            if (!items.length) return;
            e.preventDefault();
            const cur = items.indexOf(document.activeElement);
            let next = 0;
            if (e.key === 'ArrowDown') next = cur < 0 ? 0 : (cur + 1) % items.length;
            else if (e.key === 'ArrowUp') next = cur <= 0 ? items.length - 1 : cur - 1;
            else if (e.key === 'Home') next = 0;
            else if (e.key === 'End') next = items.length - 1;
            items[next].focus();
        });
    }

    // ── 6. WCAG Main Landmark Guarantee & Control Binding ─────────────────────
    function ensureMainLandmark() {
        if (typeof document === 'undefined' || !document.body) return null;
        let mainEl = document.getElementById('sentinel-main-content')
            || document.querySelector('main')
            || document.querySelector('[role="main"]')
            || document.querySelector('.main-content')
            || document.querySelector('.sentinel-page-scroll')
            || document.querySelector('.triage-layout')
            || document.querySelector('.graph-layout')
            || document.querySelector('.container');
        if (mainEl) {
            if (!mainEl.id) mainEl.id = 'sentinel-main-content';
            const skip = document.querySelector('.sentinel-skip-link');
            if (skip) skip.setAttribute('href', `#${mainEl.id}`);
            if (mainEl.tagName.toLowerCase() !== 'main' && !mainEl.getAttribute('role')) {
                mainEl.setAttribute('role', 'main');
            }
            if (!mainEl.hasAttribute('tabindex')) {
                mainEl.setAttribute('tabindex', '-1');
            }
        }
        return mainEl;
    }

    function bindTopbarUxControls() {
        if (typeof document === 'undefined') return;

        const themeBtn = document.getElementById('sentinel-theme-toggle');
        if (themeBtn && themeBtn.dataset.uxBound !== '1') {
            themeBtn.dataset.uxBound = '1';
            themeBtn.addEventListener('click', () => cycleTheme());
            syncThemeButton();
        }

        const localeSelect = document.getElementById('sentinel-locale-select');
        if (localeSelect && localeSelect.dataset.uxBound !== '1') {
            localeSelect.dataset.uxBound = '1';
            if (global.SentinelI18n) {
                localeSelect.value = global.SentinelI18n.getLocale();
            }
            localeSelect.addEventListener('change', (e) => {
                if (global.SentinelI18n) {
                    global.SentinelI18n.setLocale(e.target.value, { persist: true, announce: true });
                }
            });
        }

        const shortcutsBtn = document.getElementById('sentinel-shortcuts-trigger');
        if (shortcutsBtn && shortcutsBtn.dataset.uxBound !== '1') {
            shortcutsBtn.dataset.uxBound = '1';
            shortcutsBtn.addEventListener('click', openShortcutsDialog);
        }

        const modulesMenu = document.getElementById('sentinel-modules-menu');
        if (modulesMenu) bindRovingMenu(modulesMenu);
    }

    function bindGlobalEvents() {
        if (typeof global.addEventListener !== 'function') return;

        global.addEventListener('sentinel:request-start', startProgress);
        global.addEventListener('sentinel:request-end', finishProgress);
        global.addEventListener('sentinel:retry', (e) => showRetryBanner(e.detail || {}));
        global.addEventListener('sentinel:retry-recovered', () => {
            hideRetryBanner();
            announce(tr('net.retry_recovered', null, 'Service connection recovered.'), 'polite');
        });
        global.addEventListener('sentinel:locale-change', () => {
            syncThemeButton();
            if (typeof navigator !== 'undefined' && navigator.onLine === false) showOfflineBanner();
        });

        global.addEventListener('offline', () => {
            showOfflineBanner();
            announce(tr('net.offline_banner', null, 'You are offline — showing last loaded compliance view.'), 'assertive');
        });
        global.addEventListener('online', () => {
            void flushOfflineQueue();
            announce(tr('net.online_restored', null, 'Connection restored. Refreshing live compliance state.'), 'polite');
        });

        if (typeof document !== 'undefined') {
            document.addEventListener('keydown', (e) => {
                // Alt+T works globally to cycle Light / Dark / System theme
                if (e.altKey && !e.ctrlKey && !e.metaKey && e.key.toLowerCase() === 't') {
                    e.preventDefault();
                    cycleTheme();
                    return;
                }

                if (document.querySelector('dialog[open]')) return;
                if (isEditableTarget(document.activeElement)) return;
                if (e.ctrlKey || e.metaKey || e.altKey) return;

                const keyLower = e.key.toLowerCase();
                if (chordArmed) {
                    chordArmed = false;
                    if (chordTimer) { global.clearTimeout(chordTimer); chordTimer = null; }
                    if (handleChordKey(keyLower)) {
                        e.preventDefault();
                        return;
                    }
                }

                if (keyLower === 'g') {
                    chordArmed = true;
                    if (chordTimer) global.clearTimeout(chordTimer);
                    chordTimer = global.setTimeout(() => { chordArmed = false; chordTimer = null; }, 1100);
                    return;
                }

                if (e.key === '?') {
                    // Defer to index.html cockpit modal if present, otherwise show universal modal
                    if (!document.getElementById('shortcuts-modal')) {
                        e.preventDefault();
                        openShortcutsDialog();
                    }
                }
            });
        }
    }

    function bootstrap() {
        ensureMainLandmark();
        ensureLiveRegion('polite');
        ensureLiveRegion('assertive');
        ensureProgressBar();
        bindTopbarUxControls();
        registerServiceWorker();
        if (typeof navigator !== 'undefined' && navigator.onLine === false) {
            showOfflineBanner();
        }
    }

    bindGlobalEvents();
    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', bootstrap);
        } else {
            bootstrap();
        }
    }

    const themeApi = {
        MODES: THEME_MODES,
        getMode: () => currentThemeMode,
        getEffectiveTheme: () => resolveEffectiveTheme(currentThemeMode),
        setTheme: applyTheme,
        cycleTheme,
    };

    const keyboardApi = {
        GO_ROUTES,
        openShortcutsDialog,
        bindRovingMenu,
        handleChordKey,
    };

    const offlineApi = {
        isOnline: () => (typeof navigator === 'undefined' ? true : navigator.onLine !== false),
        enqueue: enqueueOfflineAction,
        flushQueue: flushOfflineQueue,
        getQueueSize: () => offlineQueue.length,
        clear: clearOfflineQueue,
        showRetryBanner,
        hideRetryBanner,
    };

    const uxApi = {
        announce,
        ensureMainLandmark,
        progressive: {
            startProgress,
            finishProgress,
            buildSkeletonHtml,
            renderSkeleton,
            loadSection,
        },
        theme: themeApi,
        keyboard: keyboardApi,
        offline: offlineApi,
    };

    global.SentinelTheme = themeApi;
    global.SentinelKeyboard = keyboardApi;
    global.SentinelOffline = offlineApi;
    global.SentinelUX = uxApi;

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = uxApi;
    }
})(typeof window !== 'undefined' ? window : globalThis);
