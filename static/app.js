// Handle unhandled Promise rejections globally to prevent silent failures
window.addEventListener('unhandledrejection', (event) => {
    if (event.reason?.name === 'AbortError') return;
    console.error('Unhandled Promise Rejection:', event.reason);
});

// Unified HTTP transport, CSRF, UUIDv4 Idempotency-Key, retry, and cross-tab 401 refresh
// are provided centrally by static/api-client.js + static/sentinel-query.js (loaded in <head>).

const BASE_URL = window.location.origin;
let mockMode = false;
let activeAlertId = null;

// Pagination State
let currentPage = 1;
const pageSize = 10;
let totalAlertsCount = 0;

// Chart Instances & Network Instance
let trendChartInstance = null;
let categoryChartInstance = null;
let visNetworkInstance = null;
let liveWebSocket = null;

// Seed Mock Cases Database (Cockpit 3-Pane Tier - Finding #21: loaded from static/mock-data.js)
const mockAlerts = window.AML_MOCK_DATA?.mockAlerts || [];
let activeAlerts = [...mockAlerts];


// Startup Sequence
function _bootCockpitApp() {
    log('System Initializing: Compliance Case Management Console v1.0.0', 'info');
    void initAuth();
    initWebSocket();
    void loadDashboardAnalytics();
}
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', _bootCockpitApp);
} else {
    _bootCockpitApp();
}

// ── Power Analyst Keyboard Shortcuts Engine ───────────────────────────────────
function handleEscapeKeyShortcut() {
    const modals = ['shortcuts-modal', 'executive-modal', 'sandbox-modal', 'str-modal'];
    let closedModal = false;
    modals.forEach(mId => {
        const m = document.getElementById(mId);
        if (m?.style.display === 'flex') {
            m.style.display = 'none';
            closedModal = true;
        }
    });
    if (closedModal) return true;

    if (isInputFieldActive()) {
        document.activeElement.blur();
        return true;
    }
    return false;
}

function isInteractiveElementActive() {
    const activeEl = document.activeElement;
    if (!activeEl) return false;
    const tag = activeEl.tagName.toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || tag === 'button' || tag === 'a') {
        return true;
    }
    if (activeEl.isContentEditable) return true;
    const role = (activeEl.getAttribute('role') || '').toLowerCase();
    return role === 'button' || role === 'link' || role === 'menuitem' || role === 'textbox';
}

function handleActionShortcuts(key) {
    const lowerKey = key.toLowerCase();
    if (lowerKey === 'a') {
        void resolveCurrentCase('CLOSE_FALSE_POSITIVE');
        return true;
    }
    if (lowerKey === 'b') {
        if (typeof openSarConfirmationModal === 'function') {
            openSarConfirmationModal();
        } else {
            void resolveCurrentCase('CLOSE_SAR');
        }
        return true;
    }
    if (lowerKey === 'e') {
        void escalateCurrentCase();
        return true;
    }
    return false;
}

function handleNavigationShortcuts(key) {
    if (key === 'j' || key === 'ArrowDown' || key === 'ArrowRight') {
        navigateQueue(1);
        return true;
    }
    if (key === 'k' || key === 'ArrowUp' || key === 'ArrowLeft') {
        navigateQueue(-1);
        return true;
    }
    if (key === 'Enter' && !isInteractiveElementActive()) {
        const noteInput = document.getElementById('inbox-justification');
        if (noteInput) noteInput.focus();
        return true;
    }
    return false;
}

window.addEventListener('keydown', (e) => {
    // Ignore shortcuts when a modal <dialog> is open
    if (document.querySelector('dialog[open]')) return;

    // Close any open modal on "Esc"
    if (e.key === 'Escape' && handleEscapeKeyShortcut()) {
        return;
    }

    // Handle Ctrl+Enter when typing in notes field
    if (isInputFieldActive()) {
        if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
            const activeInput = document.activeElement;
            if (activeInput?.id === 'inbox-justification') {
                e.preventDefault();
                void resolveCurrentCase('CLOSE_FALSE_POSITIVE');
            }
        }
        return;
    }

    // Never hijack OS/browser modifier combos (Ctrl+A select-all, Cmd+C copy, Alt+Left back, etc.)
    if (e.ctrlKey || e.metaKey || e.altKey) {
        return;
    }

    // Toggle Shortcuts Help modal on "?"
    if (e.key === '?' && !isInteractiveElementActive()) {
        e.preventDefault();
        toggleShortcutsModal();
        return;
    }

    // Do not hijack Enter/Space/letters when focus is on buttons, links, or interactive controls
    if (isInteractiveElementActive()) {
        return;
    }

    if (handleActionShortcuts(e.key) || handleNavigationShortcuts(e.key)) {
        e.preventDefault();
    }
});

function isInputFieldActive() {
    const activeEl = document.activeElement;
    if (!activeEl) return false;
    const tag = activeEl.tagName.toLowerCase();
    return tag === 'input' || tag === 'textarea' || tag === 'select';
}

function toggleShortcutsModal() {
    const modal = document.getElementById('shortcuts-modal');
    if (!modal) return;
    modal.style.display = (modal.style.display === 'flex') ? 'none' : 'flex';
}

function getAlertRiskClass(alert) {
    if (alert.threat_level === 'CRITICAL' || alert.ai_risk_score >= 0.85) {
        return 'high';
    }
    if (alert.threat_level === 'HIGH' || alert.ai_risk_score >= 0.6) {
        return 'med';
    }
    return 'low';
}

// ── Left Rail Queue Navigation ────────────────────────────────────────────────
function renderQueueRail() {
    const container = document.getElementById('queue-rail-items');
    if (!container) return;

    const activeCases = activeAlerts.filter(a => a.status === 'NEW' || a.status === 'OPEN' || a.status === 'ESCALATED');
    const casesToRender = activeCases.length > 0 ? activeCases : activeAlerts;

    const existingItems = container.children;
    let canPatchInPlace = existingItems.length === casesToRender.length;
    if (canPatchInPlace) {
        for (let i = 0; i < casesToRender.length; i++) {
            const alert = casesToRender[i];
            const el = existingItems[i];
            if (!el.classList.contains('queue-item') || el.dataset.id !== alert.alert_id || el.dataset.risk !== getAlertRiskClass(alert)) {
                canPatchInPlace = false;
                break;
            }
        }
    }

    if (canPatchInPlace) {
        for (let i = 0; i < casesToRender.length; i++) {
            const alert = casesToRender[i];
            existingItems[i].classList.toggle('current', alert.alert_id === activeAlertId);
        }
    } else {
        const frag = document.createDocumentFragment();
        casesToRender.forEach((alert) => {
            const item = document.createElement('div');
            const isCurrent = alert.alert_id === activeAlertId;
            const riskClass = getAlertRiskClass(alert);
            item.className = `queue-item ${isCurrent ? 'current' : ''}`;
            item.dataset.id = alert.alert_id;
            item.dataset.risk = riskClass;
            item.onclick = () => selectCase(alert.alert_id);
            item.title = alert.title || `Case ${alert.alert_id}`;

            const shortId = alert.short_id || (alert.alert_id.includes('-') ? alert.alert_id.split('-').pop() : alert.alert_id.slice(-4));

            item.innerHTML = `
                <span class="risk-dot ${riskClass}"></span>
                <span class="qid">${shortId}</span>
            `;
            frag.appendChild(item);
        });
        container.replaceChildren(frag);
    }

    const currentIndex = casesToRender.findIndex(a => a.alert_id === activeAlertId);
    const posEl = document.getElementById('queue-position-display');
    if (posEl) {
        if (currentIndex !== -1) {
            posEl.innerText = `Case ${currentIndex + 1} of ${casesToRender.length} in queue`;
        } else if (casesToRender.length > 0) {
            posEl.innerText = `Case 1 of ${casesToRender.length} in queue`;
        }
    }
}

function navigateQueue(direction) {
    const activeCases = activeAlerts.filter(a => a.status === 'NEW' || a.status === 'OPEN' || a.status === 'ESCALATED');
    const list = activeCases.length > 0 ? activeCases : activeAlerts;
    if (list.length === 0) return;

    let idx = list.findIndex(a => a.alert_id === activeAlertId);
    if (idx === -1) idx = 0;
    let nextIdx = idx + direction;
    if (nextIdx < 0) nextIdx = list.length - 1;
    if (nextIdx >= list.length) nextIdx = 0;

    selectCase(list[nextIdx].alert_id);
}

async function initAuth() {
    const sessionActive = localStorage.getItem('auth_session_active') === 'true' || sessionStorage.getItem('auth_active') === 'true';
    if (!sessionActive) {
        window.location.href = '/login';
        return;
    }

    const setProfileUI = (uname) => {
        const userWelcome = document.getElementById('user-welcome-text');
        if (userWelcome) {
            userWelcome.innerText = uname;
            userWelcome.style.display = 'inline';
        }
        const avatar = document.getElementById('user-avatar-initials');
        if (avatar) {
            const parts = uname.split(/[._\s-]+/);
            avatar.innerText = parts.length >= 2 ? (parts[0][0] + parts[1][0]).toUpperCase() : uname.slice(0, 2).toUpperCase();
        }
    };

    try {
        const user = window.SentinelQuery
            ? await window.SentinelQuery.fetchJson(['auth', 'me'], `${BASE_URL}/api/v1/auth/me`, { staleTime: 60000 })
            : await fetch(`${BASE_URL}/api/v1/auth/me`, { headers: getAuthHeaders() }).then((r) => (r.ok ? r.json() : null));
        if (user) {
            localStorage.setItem('auth_session_active', 'true');
            localStorage.setItem('username', user.username);
            localStorage.setItem('role', user.role);
            setProfileUI(user.username);
            applyRoleBasedVisibility(user.role);
            await checkServerStatus();
            await loadAlerts();
            return;
        }
    } catch (e) {
        console.warn("Could not fetch session profile:", e);
    }

    const username = localStorage.getItem('username') || 'compliance.analyst';
    setProfileUI(username);
    applyRoleBasedVisibility();
    await checkServerStatus();
    await loadAlerts();
}

function applyRoleBasedVisibility(role) {
    role = role || localStorage.getItem('role') || 'ANALYST';
    const isAdmin = ['ADMIN', 'SUPER_ADMIN', 'TENANT_ADMIN'].includes(role);
    const ruleNav = document.getElementById('nav-rule-builder');
    const userNav = document.getElementById('nav-user-admin');
    if (ruleNav) ruleNav.style.display = isAdmin ? 'inline-flex' : 'none';
    if (userNav) userNav.style.display = isAdmin ? 'inline-flex' : 'none';

    // Dynamic data-role visibility filtering
    document.querySelectorAll('[data-role]').forEach(el => {
        const allowed = (el.dataset.role || '').split(',').map(r => r.trim());
        const hasAccess = allowed.includes(role) || ['ADMIN', 'SUPER_ADMIN'].includes(role);
        el.style.display = hasAccess ? '' : 'none';
    });
}

async function logout() {
    try {
        await fetch(`${BASE_URL}/api/v1/auth/logout`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...getAuthHeaders() }
        });
    } catch (e) {
        console.warn("Logout request failed:", e);
    }
    localStorage.removeItem('auth_session_active');
    localStorage.removeItem('jwt_token');
    localStorage.removeItem('access_token');
    localStorage.removeItem('username');
    localStorage.removeItem('role');
    sessionStorage.removeItem('auth_active');
    log('Logged out successfully.', 'info');
    window.location.href = '/login';
}

function getAuthHeaders() {
    return { 'X-CSRF-Protection': '1' };
}

function setMockMode(enabled) {
    mockMode = enabled;
    const banner = document.getElementById('mock-mode-banner');
    const badge = document.getElementById('app-status-badge');
    const statusText = document.getElementById('app-status-text');

    if (enabled) {
        if (banner) banner.style.display = 'block';
        if (badge) badge.classList.remove('online');
        if (statusText) statusText.innerText = 'Mock Database Mode';
    } else {
        if (banner) banner.style.display = 'none';
        if (badge) badge.classList.add('online');
        if (statusText) statusText.innerText = 'Compliance Engine Online';
    }
}

async function checkServerStatus() {
    try {
        const response = await fetch(`${BASE_URL}/health/live`, {
            headers: {
                'Accept': 'application/json',
                ...getAuthHeaders()
            }
        });
        if (response.ok) {
            const data = await response.json().catch(() => ({ service: 'aml-platform' }));
            setMockMode(false);
            log(`Connected to ingestion scoring core: ${data.service || 'aml-platform'}`, 'success');
            return true;
        } else {
            throw new Error(`Server returned HTTP ${response.status}`);
        }
    } catch (e) {
        // Fall back to mock mode when the live ingestion scoring core is unreachable
        setMockMode(true);
        log(`Database Gateway offline (${e.message}). Simulated mock evaluation activated.`, 'warn');
        return false;
    }
}

// ── Real-Time WebSocket Connection & Debounced Live Reload ───────────────────
let _liveReloadDebounceTimer = null;

function scheduleLiveRefresh() {
    if (_liveReloadDebounceTimer) clearTimeout(_liveReloadDebounceTimer);
    _liveReloadDebounceTimer = setTimeout(() => {
        if (window.SentinelQuery) {
            window.SentinelQuery.invalidateQueries(['alerts']);
            window.SentinelQuery.invalidateQueries(['metrics']);
        }
        void loadAlerts();
        void loadDashboardAnalytics(true);
    }, 2500);
}

let wsHeartbeatTimer = null;
let wsReconnectAttempts = 0;
const _seenWsEvents = new Set();

function handleWebSocketEvent(data) {
    switch (data.event) {
        case 'NEW_ALERT':
            log(`⚡ REAL-TIME EVENT: New Alert Triggered! Rule: ${data.rule_name}, Threat: ${data.threat_level}`, 'err');
            scheduleLiveRefresh();
            break;
        case 'NEW_TRANSACTION':
            log(`📥 LIVE TRANSACTION: Ingested $${data.amount} ${data.currency} (Score: ${Math.round(data.risk_score * 100)}%)`, 'info');
            break;
        case 'ALERT_RESOLVED':
            log(`✅ REAL-TIME EVENT: Case Resolved. Status: ${data.status}`, 'success');
            scheduleLiveRefresh();
            break;
        case 'ALERT_ESCALATED':
            log(`⚠️ REAL-TIME EVENT: Case Escalated by ${data.escalated_by}. Status: ${data.status}`, 'warn');
            scheduleLiveRefresh();
            break;
        case 'ALERT_ASSIGNED':
            log(`👤 REAL-TIME EVENT: Case assigned to ${data.assigned_officer}`, 'info');
            scheduleLiveRefresh();
            break;
        case 'GRAPH_SYNCED':
            log(`🕸️ REAL-TIME GRAPH: Synced edge $${data.amount} (${data.sender_account} → ${data.receiver_account})`, 'info');
            if (activeAlertId) {
                const alert = activeAlerts.find(a => a.alert_id === activeAlertId);
                if (alert) void loadGraphData(activeAlertId, alert);
            }
            break;
        case 'STR_BATCH_GENERATED':
            log(`📦 REAL-TIME EVENT: Sealed STR batch container ${data.batch_id} with ${data.record_count} records.`, 'success');
            void loadSTRBatches();
            break;
        case 'STR_BATCH_TRANSMITTED':
            log(`🚀 REAL-TIME EVENT: Transmitted STR batch package ${data.batch_id}. Status: ${data.status}`, 'success');
            void loadSTRBatches();
            break;
        case 'WATCHLIST_SYNCED':
            log(`🔄 REAL-TIME EVENT: Global Watchlists Synced! ${data.total_records} records processed across OFAC, World-Check & Dow Jones.`, 'success');
            break;
        default:
            break;
    }
}

let wsReconnectTimer = null;

function initWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws/live-stream`;

    if (wsReconnectTimer) {
        clearTimeout(wsReconnectTimer);
        wsReconnectTimer = null;
    }

    try {
        if (liveWebSocket) {
            liveWebSocket.onclose = null;
            try { liveWebSocket.close(); } catch (_) {
                // Ignore failure when closing disconnected socket
            }
        }
        liveWebSocket = new WebSocket(wsUrl);

        liveWebSocket.onopen = () => {
            wsReconnectAttempts = 0;
            window._wsAuthRefreshTried = false;
            if (window.SentinelShell) window.SentinelShell.setConnectionState('connected');
            log('Established live WebSocket connection for event feeds.', 'success');
            if (wsHeartbeatTimer) clearInterval(wsHeartbeatTimer);
            wsHeartbeatTimer = setInterval(() => {
                if (liveWebSocket?.readyState === WebSocket.OPEN) {
                    liveWebSocket.send('ping');
                }
            }, 30000);
        };

        liveWebSocket.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);
                if (data.event === 'pong') return;

                const eventFingerprint = data.event_id || `${data.event}:${data.transaction_id || data.alert_id || ''}:${data.timestamp || ''}`;
                if (_seenWsEvents.has(eventFingerprint)) return;
                _seenWsEvents.add(eventFingerprint);
                if (_seenWsEvents.size > 2000) {
                    const first = _seenWsEvents.values().next().value;
                    _seenWsEvents.delete(first);
                }

                handleWebSocketEvent(data);
            } catch (e) {
                // Ignore raw non-JSON string payloads
            }
        };

        liveWebSocket.onclose = async (ev) => {
            if (wsHeartbeatTimer) clearInterval(wsHeartbeatTimer);
            // P2-06: Attempt one silent token refresh on 1008 before halting reconnect
            if (ev && (ev.code === 1008 || ev.code === 4401 || ev.code === 4403)) {
                if (ev.code === 1008 && !window._wsAuthRefreshTried) {
                    window._wsAuthRefreshTried = true;
                    try {
                        const r = await fetch('/api/v1/auth/refresh', {
                            method: 'POST',
                            credentials: 'include',
                            headers: { 'X-CSRF-Protection': '1' }
                        });
                        if (r.ok) {
                            setTimeout(initWebSocket, 500);
                            return;
                        }
                    } catch (_) { /* ignore */ }
                }
                if (window.SentinelShell) {
                    window.SentinelShell.setConnectionState('offline', 'Live stream closed: authentication required');
                }
                log(`WebSocket closed due to policy/auth (${ev.code}); automatic reconnect halted.`, 'warn');
                return;
            }
            // Full Jitter Exponential Backoff using crypto PRNG (fixes P2-04 & P2-06)
            const randUnit = () => {
                const buf = new Uint32Array(1);
                crypto.getRandomValues(buf);
                return buf[0] / 4294967296;
            };
            const ceiling = Math.min(30000, 1000 * Math.pow(2, Math.min(wsReconnectAttempts, 5)));
            const retryDelay = Math.max(500, Math.round(randUnit() * ceiling));
            wsReconnectAttempts++;
            if (window.SentinelShell) {
                window.SentinelShell.setConnectionState(
                    wsReconnectAttempts >= 3 ? 'offline' : 'reconnecting',
                    `Live stream disconnected — retrying in ${(retryDelay / 1000).toFixed(0)}s`
                );
            }
            log(`WebSocket feed disconnected. Reconnecting in ${(retryDelay / 1000).toFixed(1)}s...`, 'warn');
            wsReconnectTimer = setTimeout(initWebSocket, retryDelay);
        };
    } catch (e) {
        log(`WebSocket initialization error: ${e.message}`, 'warn');
        if (wsHeartbeatTimer) clearInterval(wsHeartbeatTimer);
        const buf = new Uint32Array(1);
        crypto.getRandomValues(buf);
        wsReconnectTimer = setTimeout(initWebSocket, Math.round(2000 + (buf[0] / 4294967296) * 3000));
    }
}

let _logScrollScheduled = false;

function log(msg, type = 'info') {
    const feed = document.getElementById('log-feed');
    if (!feed) return;
    const entry = document.createElement('div');
    entry.className = `log-entry ${type}`;

    const timeSpan = document.createElement('span');
    timeSpan.className = 'log-time';
    timeSpan.innerText = new Date().toLocaleTimeString();

    const textSpan = document.createElement('span');
    textSpan.innerText = msg;

    entry.appendChild(timeSpan);
    entry.appendChild(textSpan);
    feed.appendChild(entry);

    // Prevent memory leaks: cap feed at 200 elements
    while (feed.children.length > 200) {
        feed.firstChild?.remove();
    }
    if (!_logScrollScheduled) {
        _logScrollScheduled = true;
        requestAnimationFrame(() => {
            _logScrollScheduled = false;
            feed.scrollTop = feed.scrollHeight;
        });
    }
}

function switchTab(tabId, btn) {
    document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));

    document.getElementById(tabId).classList.add('active');
    btn.classList.add('active');
    log(`Switched to tab views: ${tabId.replace('-tab', '')}`, 'info');
}

// ── Dynamic Dashboard Analytics & Chart.js ─────────────────────────────────────
async function loadDashboardAnalytics(force = false) {
    try {
        const metrics = window.SentinelQuery
            ? await window.SentinelQuery.fetchJson(['metrics', 'dashboard'], `${BASE_URL}/api/v1/metrics/dashboard`, {
                staleTime: 15000,
                force: Boolean(force),
                abortKey: 'dashboard-metrics',
            })
            : await fetch(`${BASE_URL}/api/v1/metrics/dashboard`, { headers: getAuthHeaders() }).then((r) => {
                if (!r.ok) throw new Error(`Dashboard metrics request failed with HTTP ${r.status}`);
                return r.json();
            });
        if (!metrics) return;
        if (mockMode) setMockMode(false);

        // 1. KPI Cards
        const activeEl = document.getElementById('metric-active-cases');
        const critEl = document.getElementById('metric-critical-cases');
        const avgResEl = document.getElementById('metric-avg-resolution');
        const escRateEl = document.getElementById('metric-escalation-rate');
        if (activeEl) activeEl.innerText = metrics.active_cases || 0;
        if (critEl) critEl.innerText = metrics.critical_cases || 0;
        if (avgResEl) avgResEl.innerText = metrics.avg_resolution_hours != null ? metrics.avg_resolution_hours : '0.0';
        if (escRateEl) escRateEl.innerText = metrics.escalation_rate != null ? `${metrics.escalation_rate}%` : '0.0%';

        // 2. Render Chart.js Daily Trend Line Chart
        renderDailyTrendChart(metrics.daily_trend.labels, metrics.daily_trend.data);

        // 3. Render Chart.js Category Distribution Doughnut Chart
        renderCategoryChart(metrics.category_distribution);

        // 4. Render Analyst Leaderboard Table
        renderLeaderboard(metrics.analyst_leaderboard);

    } catch (e) {
        log(`Failed to fetch dashboard metrics: ${e.message}.`, 'warn');
    }
}

function _chartThemeColors() {
    const cs = getComputedStyle(document.documentElement);
    const isDark = document.documentElement.dataset.theme === 'dark';
    return {
        inkSoft: cs.getPropertyValue('--ink-soft').trim() || (isDark ? '#C1C7D0' : '#4B4F5A'),
        gridColor: isDark ? 'rgba(255, 255, 255, 0.08)' : 'rgba(20, 21, 23, 0.06)',
        panel: cs.getPropertyValue('--panel').trim() || (isDark ? '#181C23' : '#FFFFFF'),
        line: isDark ? '#60A5FA' : '#3d6b99',
        fill: isDark ? 'rgba(96, 165, 250, 0.16)' : 'rgba(61, 107, 153, 0.15)',
    };
}

function renderDailyTrendChart(labels, data) {
    const ctx = document.getElementById('alert-trend-chart');
    if (!ctx) return;
    const tc = _chartThemeColors();

    if (trendChartInstance) {
        trendChartInstance.data.labels = labels;
        trendChartInstance.data.datasets[0].data = data;
        trendChartInstance.update();
        return;
    }

    trendChartInstance = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: 'Daily Alert Count',
                data: data,
                borderColor: tc.line,
                backgroundColor: tc.fill,
                borderWidth: 3,
                fill: true,
                tension: 0.35,
                pointRadius: 4,
                pointBackgroundColor: tc.line
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: { beginAtZero: true, ticks: { color: tc.inkSoft }, grid: { color: tc.gridColor } },
                x: { ticks: { color: tc.inkSoft }, grid: { display: false } }
            }
        }
    });
}

function renderCategoryChart(categories) {
    const ctx = document.getElementById('alert-category-chart');
    if (!ctx) return;
    const tc = _chartThemeColors();

    const labels = categories.map(c => c.category.replaceAll('_', ' '));
    const counts = categories.map(c => c.count);

    if (categoryChartInstance) {
        categoryChartInstance.data.labels = labels;
        categoryChartInstance.data.datasets[0].data = counts;
        categoryChartInstance.update();
        return;
    }

    categoryChartInstance = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: counts,
                backgroundColor: [
                    '#d97706',
                    '#3d6b99',
                    '#dc2626',
                    '#10b981',
                    '#8b5cf6'
                ],
                borderWidth: 2,
                borderColor: tc.panel
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'right', labels: { color: tc.inkSoft, boxWidth: 12, font: { size: 11 } } }
            }
        }
    });
}

window.addEventListener('sentinel:theme-change', () => {
    const tc = _chartThemeColors();
    if (trendChartInstance) {
        trendChartInstance.data.datasets[0].borderColor = tc.line;
        trendChartInstance.data.datasets[0].backgroundColor = tc.fill;
        trendChartInstance.data.datasets[0].pointBackgroundColor = tc.line;
        trendChartInstance.options.scales.y.ticks.color = tc.inkSoft;
        trendChartInstance.options.scales.y.grid.color = tc.gridColor;
        trendChartInstance.options.scales.x.ticks.color = tc.inkSoft;
        trendChartInstance.update('none');
    }
    if (categoryChartInstance) {
        categoryChartInstance.data.datasets[0].borderColor = tc.panel;
        categoryChartInstance.options.plugins.legend.labels.color = tc.inkSoft;
        categoryChartInstance.update('none');
    }
});

function renderLeaderboard(analysts) {
    const tbody = document.getElementById('leaderboard-tbody');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (!analysts || analysts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4" style="text-align: center; color: var(--ink-soft);">No active analyst workloads recorded.</td></tr>';
        return;
    }

    analysts.forEach(item => {
        const tr = document.createElement('tr');
        let badgeClass = 'badge-green';
        if (item.active_cases >= 4) {
            badgeClass = 'badge-red';
        } else if (item.active_cases >= 2) {
            badgeClass = 'badge-orange';
        }

        let tierBadgeClass = 'badge-blue';
        if (item.risk_tier === 'Critical') {
            tierBadgeClass = 'badge-red';
        } else if (item.risk_tier === 'High') {
            tierBadgeClass = 'badge-orange';
        }

        tr.innerHTML = `
            <td><strong>${_esc(String(item.username || '').replaceAll('_', ' '))}</strong></td>
            <td><span class="badge ${badgeClass}">${Number(item.active_cases || 0)} Active</span></td>
            <td>${_esc(item.resolution_rate)}</td>
            <td><span class="badge ${tierBadgeClass}">${_esc(item.risk_tier)}</span></td>
        `;
        tbody.appendChild(tr);
    });
}

function renderMockCharts() {
    renderDailyTrendChart(['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], [12, 19, 14, 25, 22, 30, 18]);
    renderCategoryChart([
        { category: "STRUCTURING_SMURFING", count: 18 },
        { category: "LARGE_TRANSACTION", count: 14 },
        { category: "SANCTIONS_MATCH", count: 11 }
    ]);
    renderLeaderboard([
        { username: "Sarah Jenkins", active_cases: 4, resolution_rate: "94%", risk_tier: "Critical" },
        { username: "Alex Rivera", active_cases: 3, resolution_rate: "88%", risk_tier: "High" },
        { username: "David Chen", active_cases: 2, resolution_rate: "91%", risk_tier: "Normal" },
        { username: "Emma Watson", active_cases: 1, resolution_rate: "96%", risk_tier: "Normal" }
    ]);
}

// Global search and filter state
let activeSearchTerm = '';
let activeSeverityFilter = 'ALL';

function formatTenure(dateStr) {
    if (!dateStr) return 'Verified';
    const d = new Date(dateStr);
    const months = Math.max(1, Math.round((Date.now() - d.getTime()) / (30 * 86400 * 1000)));
    return months >= 12 ? `${Math.floor(months / 12)}y ${months % 12}m` : `${months} mo`;
}

function mapApiAlertToClientModel(alert) {
    const tx = alert.transaction || {};
    const amountFormatted = tx.amount ? '$' + Number(tx.amount).toLocaleString('en-US', { minimumFractionDigits: 2 }) : '$0.00';
    const senderName = tx.sender_name || tx.sender || '—';
    const receiverName = tx.receiver_name || tx.receiver || '—';
    const tenure = alert.account_created_at ? formatTenure(alert.account_created_at) : '—';
    const riskTier = alert.sender_risk_tier || 'STANDARD';
    const rawScore = (alert.ai_risk_score !== null && alert.ai_risk_score !== undefined) ? Number(alert.ai_risk_score) : null;

    return {
        alert_id: alert.alert_id || alert.id,
        short_id: (alert.alert_id || alert.id) ? String(alert.alert_id || alert.id).slice(-6) : 'N/A',
        title: `${(alert.rule_name || 'AML ALERT').replaceAll('_', ' ')} — ${amountFormatted} (${senderName} → ${receiverName})`,
        rule_name: alert.rule_name || 'COMPLIANCE_ALERT',
        threat_level: alert.threat_level || 'MEDIUM',
        ai_risk_score: rawScore !== null ? rawScore : 0,
        status: alert.status || 'OPEN',
        created_at: alert.created_at || null,
        assignee: alert.assignee || 'Unassigned',
        threshold_proximity: rawScore !== null ? `${Math.round(rawScore * 100)}%` : '—',
        channel: tx.channel || '—',
        counterparty_jurisdiction: tx.country || '—',
        prior_30d_txns: '—',
        account_tenure: tenure,
        rules_triggered_count: 1,
        model_version: alert.explainability?.model_version || 'Production RBA',
        transaction: {
            amount: tx.amount || 0,
            currency: tx.currency || 'USD',
            timestamp: tx.timestamp || alert.created_at || null,
            sender: tx.sender || '—',
            sender_account: tx.sender || '—',
            sender_name: senderName,
            receiver: tx.receiver || '—',
            receiver_account: tx.receiver || '—',
            receiver_name: receiverName,
            channel: tx.channel || '—',
            country: tx.country || '—'
        },
        rules_triggered: [
            { code: alert.rule_name || 'RULE', desc: `— Triggered ${(alert.rule_name || 'compliance rule').replaceAll('_', ' ')}`, critical: alert.threat_level === 'CRITICAL' }
        ],
        explainability: alert.explainability || null,
        entity: {
            name: senderName,
            nationality: tx.country || '—',
            tier: `${riskTier} Risk`,
            connected: receiverName,
            customer_since: tenure,
            occupation: `${riskTier} Risk Account`,
            pep: alert.pep_status || 'Pending Screening',
            sanctions: alert.sanctions_status || 'Pending Screening',
            adverse_media: alert.adverse_media_status || 'Pending Screening'
        },
        linked_entities: [],
        prior_alerts: [],
        ledger: []
    };
}

function renderMockAlertsQueue() {
    renderInbox(activeAlerts);
    renderQueueRail();
    if (activeAlerts.length > 0) {
        const currentId = (activeAlertId && activeAlerts.some(a => a.alert_id === activeAlertId)) ? activeAlertId : activeAlerts[0].alert_id;
        selectCase(currentId);
    }
    updatePaginationControls(activeAlerts.length);
}

// TAB 1 & 2: Alerts and Triage loading
function buildAlertsUrl() {
    let url = `${BASE_URL}/api/v1/alerts?page=${currentPage}&limit=${pageSize}`;
    if (activeSearchTerm) url += `&search=${encodeURIComponent(activeSearchTerm)}`;
    if (activeSeverityFilter && activeSeverityFilter !== 'ALL') url += `&severity=${encodeURIComponent(activeSeverityFilter)}`;
    return url;
}

function _applyLoadedAlerts(data, xTotalCount) {
    if (mockMode) setMockMode(false);
    totalAlertsCount = xTotalCount ? Number.parseInt(xTotalCount, 10) : data.length;
    activeAlerts = Array.isArray(data) ? data.map(mapApiAlertToClientModel) : [];

    renderInbox(activeAlerts);
    renderQueueRail();
    if (activeAlerts.length > 0) {
        const urlParams = new URLSearchParams(window.location.search);
        const urlAlertId = urlParams.get('alert_id');
        const urlCaseId = urlParams.get('case_id');
        let currentId = activeAlerts[0].alert_id;
        if (urlAlertId && activeAlerts.some(a => a.alert_id === urlAlertId)) {
            currentId = urlAlertId;
        } else if (urlCaseId && activeAlerts.some(a => String(a.active_case_id || '') === urlCaseId || a.alert_id === urlCaseId)) {
            const matched = activeAlerts.find(a => String(a.active_case_id || '') === urlCaseId || a.alert_id === urlCaseId);
            if (matched) currentId = matched.alert_id;
        } else if (activeAlertId && activeAlerts.some(a => a.alert_id === activeAlertId)) {
            currentId = activeAlertId;
        }
        selectCase(currentId);
    } else {
        const titleEl = document.getElementById('evidence-txn-title');
        const subEl = document.getElementById('evidence-txn-sub');
        const topIdEl = document.getElementById('topbar-case-id');
        if (topIdEl) topIdEl.innerText = 'NO OPEN CASES';
        if (titleEl) titleEl.innerText = 'No open alerts in your queue';
        if (subEl) subEl.innerText = 'All alerts for this tenant have been resolved or filtered out.';
    }
    updatePaginationControls(totalAlertsCount);
}

async function loadAlerts(search = null, severity = null) {
    if (search !== null) activeSearchTerm = search;
    if (severity !== null) activeSeverityFilter = severity;

    log('Loading telemetry cases queue...', 'info');
    if (mockMode) {
        renderMockAlertsQueue();
        return;
    }

    try {
        const response = await fetch(buildAlertsUrl(), {
            headers: getAuthHeaders()
        });

        if (response.status === 401) {
            await logout();
            return;
        }

        if (!response.ok) throw new Error('Alerts fetch failed with HTTP ' + response.status);
        const data = await response.json();
        _applyLoadedAlerts(data, response.headers.get('X-Total-Count'));
        log(`Synced telemetry page ${currentPage} from postgres connection pool.`, 'success');
    } catch (e) {
        log(`Failed to fetch cases from API: ${e.message}`, 'error');
        activeAlerts = [];
        renderInbox(activeAlerts);
        renderQueueRail();
        updatePaginationControls(0);
    }
}

function updatePaginationControls(totalCount) {
    const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
    if (currentPage > totalPages) {
        currentPage = totalPages;
    }

    const start = totalCount === 0 ? 0 : (currentPage - 1) * pageSize + 1;
    const end = Math.min(currentPage * pageSize, totalCount);

    const startEl = document.getElementById('pagination-start');
    const endEl = document.getElementById('pagination-end');
    const totalEl = document.getElementById('pagination-total');
    const pageEl = document.getElementById('current-page-display');
    const prevBtn = document.getElementById('prev-page-btn');
    const nextBtn = document.getElementById('next-page-btn');

    if (startEl) startEl.innerText = start;
    if (endEl) endEl.innerText = end;
    if (totalEl) totalEl.innerText = totalCount;
    if (pageEl) pageEl.innerText = `Page ${currentPage} of ${totalPages}`;

    if (prevBtn) prevBtn.disabled = (currentPage === 1);
    if (nextBtn) nextBtn.disabled = (currentPage === totalPages);
}

function prevPage() {
    if (currentPage > 1) {
        currentPage--;
        void loadAlerts();
    }
}

function nextPage() {
    const totalPages = Math.ceil(totalAlertsCount / pageSize);
    if (currentPage < totalPages) {
        currentPage++;
        void loadAlerts();
    }
}

function renderInbox(alertsList) {
    const tbody = document.getElementById('inbox-tbody');
    const empty = document.getElementById('inbox-empty');
    if (!tbody) return;
    tbody.innerHTML = '';

    const activeCases = alertsList.filter(a => a.status === 'NEW' || a.status === 'OPEN');

    if (activeCases.length === 0) {
        if (empty) empty.style.display = 'flex';
        return;
    }
    if (empty) empty.style.display = 'none';

    activeCases.forEach(alert => {
        const tr = document.createElement('tr');
        tr.className = 'clickable';
        if (activeAlertId === alert.alert_id) {
            tr.className += ' active';
        }
        tr.onclick = () => selectCase(alert.alert_id);

        const safeAlertId = _esc(alert.alert_id || '');
        const idStr = `<code>${_esc(String(alert.alert_id || '').substring(0, 8))}...</code>`;
        const threatClass = alert.threat_level === 'CRITICAL' ? 'badge-red' : 'badge-orange';
        const threatBadge = `<span class="badge ${threatClass}">${_esc(alert.threat_level || '')}</span>`;
        const ruleBadge = `<strong>${_esc(String(alert.rule_name || '').replaceAll('_', ' '))}</strong>`;
        const senderBrief = _esc(String(alert.transaction?.sender || '').substring(0, 10)) + '...';
        const receiverBrief = _esc(String(alert.transaction?.receiver || '').substring(0, 10)) + '...';

        tr.innerHTML = `
            <td style="text-align: center;"><input type="checkbox" class="alert-row-checkbox" value="${safeAlertId}" onclick="event.stopPropagation(); updateBulkActionBar();"></td>
            <td>${idStr}</td>
            <td>${threatBadge}</td>
            <td><strong>${Math.round(Number(alert.ai_risk_score || 0) * 100)}%</strong></td>
            <td>${ruleBadge}</td>
            <td><code>${senderBrief}</code> → <code>${receiverBrief}</code></td>
            <td>${_esc(new Date(alert.created_at).toLocaleTimeString())}</td>
            <td><span class="badge badge-blue">${_esc(alert.assignee || 'Unassigned')}</span></td>
        `;
        tbody.appendChild(tr);
    });
    updateBulkActionBar();
}

function toggleSelectAllAlerts(masterCb) {
    const checkboxes = document.querySelectorAll('.alert-row-checkbox');
    checkboxes.forEach(cb => {
        cb.checked = masterCb.checked;
    });
    updateBulkActionBar();
}

function updateBulkActionBar() {
    const selectedBoxes = document.querySelectorAll('.alert-row-checkbox:checked');
    const bar = document.getElementById('bulk-action-bar');
    const countSpan = document.getElementById('bulk-selected-count');
    const masterCb = document.getElementById('select-all-alerts');
    const allBoxes = document.querySelectorAll('.alert-row-checkbox');

    if (!bar || !countSpan) return;

    const selectedCount = selectedBoxes.length;
    countSpan.innerText = selectedCount;

    if (selectedCount > 0) {
        bar.style.display = 'flex';
    } else {
        bar.style.display = 'none';
    }

    if (masterCb && allBoxes.length > 0) {
        masterCb.checked = (selectedCount === allBoxes.length);
    }
}

async function executeBulkResolve(action) {
    const selectedBoxes = Array.from(document.querySelectorAll('.alert-row-checkbox:checked'));
    const ids = selectedBoxes.map(cb => cb.value);
    if (ids.length === 0) return;

    const actionText = action === 'CLOSE_SAR' ? 'File Regulatory SAR' : 'Dismiss as False Positive';
    const note = await window.SentinelDialog.prompt(
        `Enter mandatory investigation notes for batch processing ${ids.length} selected alerts (${actionText}):`,
        '',
        { title: 'Batch Investigation Rationale' }
    );
    if (!note || note.trim().length < 5) {
        await window.SentinelDialog.alert('A valid investigation justification (minimum 5 characters) is required for batch action execution.');
        return;
    }

    log(`Executing batch ${action} on ${ids.length} selected cases...`, 'info');

    if (mockMode) {
        ids.forEach(id => {
            const idx = activeAlerts.findIndex(a => a.alert_id === id);
            if (idx !== -1) {
                activeAlerts[idx].status = action === 'CLOSE_SAR' ? 'CLOSED_SAR' : 'CLOSED_FALSE_POSITIVE';
            }
        });
        log(`Mock batch resolved ${ids.length} alerts successfully.`, 'success');
        void loadAlerts();
        void loadDashboardAnalytics();
        return;
    }

    try {
        const response = await fetch(`${BASE_URL}/api/v1/alerts/bulk-action`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...getAuthHeaders()
            },
            body: JSON.stringify({
                alert_ids: ids,
                action: action,
                justification: note.trim()
            })
        });

        if (response.status === 401) {
            await logout();
            return;
        }

        if (!response.ok) throw new Error(`Bulk action request failed with HTTP ${response.status}`);
        const res = await response.json();
        log(`Batch Operation Succeeded: ${res.message}`, 'success');
        void loadAlerts();
        void loadDashboardAnalytics();
    } catch (e) {
        log(`Bulk resolution failed: ${e.message}. Please verify database pool or network connections.`, 'warn');
    }
}

async function exportAlertsCSV() {
    log('Preparing compliance CSV audit export download...', 'info');
    try {
        const response = await fetch(`${BASE_URL}/api/v1/alerts/export/csv`, {
            headers: getAuthHeaders()
        });
        if (!response.ok) throw new Error(`CSV export request failed with HTTP ${response.status}`);
        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `aml_alerts_audit_${new Date().toISOString().slice(0, 10)}.csv`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        window.URL.revokeObjectURL(url);
        log('CSV compliance audit export successfully downloaded.', 'success');
    } catch (e) {
        log(`CSV export failed: ${e.message}. Please verify API connection.`, 'warn');
    }
}

async function exportAlertsPDF() {
    log('Generating FinCEN regulatory audit report preview...', 'info');
    try {
        const win = window.open(`${BASE_URL}/api/v1/alerts/export/pdf`, '_blank');
        if (win) win.focus();
        log('Audit report preview window launched.', 'success');
    } catch (e) {
        log(`Failed to launch audit report preview: ${e.message}`, 'warn');
    }
}

let searchDebounceTimer = null;
function filterInboxTable() {
    const searchInput = document.getElementById('inbox-search');
    const severityInput = document.getElementById('inbox-filter-severity');
    const searchVal = searchInput ? searchInput.value.trim() : '';
    const severityVal = severityInput ? severityInput.value : 'ALL';

    if (mockMode) {
        const filtered = activeAlerts.filter(alert => {
            const matchesSearch = alert.transaction.sender.toLowerCase().includes(searchVal.toLowerCase()) ||
                alert.transaction.receiver.toLowerCase().includes(searchVal.toLowerCase()) ||
                alert.alert_id.toLowerCase().includes(searchVal.toLowerCase());
            const matchesSeverity = severityVal === 'ALL' || alert.threat_level === severityVal;
            return matchesSearch && matchesSeverity;
        });
        renderInbox(filtered);
        return;
    }

    clearTimeout(searchDebounceTimer);
    searchDebounceTimer = setTimeout(() => {
        currentPage = 1;
        void loadAlerts(searchVal, severityVal);
    }, 300);
}

let caseLockHeartbeat = null;
let currentCaseLockToken = null;
let currentLockedCaseId = null;
let caseLockReqSeq = 0;

function _setCaseEditingDisabled(disabled) {
    ['btn-approve-case', 'btn-escalate-case', 'btn-block-case', 'inbox-justification', 'mobile-inbox-justification']
        .forEach((id) => {
            const el = document.getElementById(id);
            if (el) el.disabled = Boolean(disabled);
        });
}

function _esc(val) {
    if (typeof window.escapeHtml === 'function') return window.escapeHtml(val);
    if (val === null || val === undefined) return '';
    return String(val)
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#39;');
}

function _handleCaseLockConflict(data, banner, textEl, timerEl, forceBtn) {
    const holder = _esc(data?.detail?.lock_info?.locked_by_name || 'another investigator');
    currentCaseLockToken = null;
    currentLockedCaseId = null;
    _setCaseEditingDisabled(true);
    if (banner) {
        banner.style.display = 'flex';
        banner.style.background = '#FEF2F2';
        banner.style.borderColor = '#FECACA';
        banner.style.color = '#991B1B';
    }
    if (textEl) textEl.innerHTML = `⚠️ <strong>Locked by ${holder}</strong> — Editing disabled to prevent data collisions.`;
    if (timerEl) timerEl.innerText = 'Read-Only Mode';
    const role = localStorage.getItem('role') || 'ANALYST';
    if (forceBtn && ['ADMIN', 'SUPER_ADMIN', 'MLRO'].includes(role)) {
        forceBtn.style.display = 'inline-block';
    }
}

function _handleCaseLockAcquired(data, banner, textEl, timerEl, forceBtn, caseId, reqSeq) {
    const lockToken = data.lock?.lock_token;
    if (reqSeq !== caseLockReqSeq || !lockToken) return;
    currentCaseLockToken = lockToken;
    currentLockedCaseId = caseId;
    _setCaseEditingDisabled(false);
    // Keep normal edit-lock acquisition silent; only display banner on conflict or lock revocation
    if (banner) banner.style.display = 'none';
    if (forceBtn) forceBtn.style.display = 'none';

    caseLockHeartbeat = setInterval(async () => {
        if (currentLockedCaseId !== caseId || currentCaseLockToken !== lockToken) {
            clearInterval(caseLockHeartbeat);
            return;
        }
        try {
            const hbRes = await fetch(`${BASE_URL}/api/v1/locks/ALERT/${caseId}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
                body: JSON.stringify({ lock_token: lockToken, ttl_seconds: 300 })
            });
            if (currentLockedCaseId !== caseId || currentCaseLockToken !== lockToken) return;
            if (hbRes.status === 401 || hbRes.status === 404 || hbRes.status === 409 || !hbRes.ok) {
                clearInterval(caseLockHeartbeat);
                caseLockHeartbeat = null;
                currentCaseLockToken = null;
                currentLockedCaseId = null;
                _setCaseEditingDisabled(true);
                if (banner) {
                    banner.style.display = 'flex';
                    banner.style.background = '#FDF2F1';
                    banner.style.borderColor = 'rgba(193,59,51,0.35)';
                    banner.style.color = '#A82E27';
                }
                if (textEl) textEl.innerHTML = '<strong>Session paused:</strong> Another user took over or your edit session expired. Reload to continue.';
                if (timerEl) timerEl.innerText = 'Read-Only Mode';
            }
        } catch (err) {
            console.warn('Case lock heartbeat error:', err);
        }
    }, 60000);
}

async function acquireCaseLock(caseId) {
    const reqSeq = ++caseLockReqSeq;
    if (caseLockHeartbeat) {
        clearInterval(caseLockHeartbeat);
        caseLockHeartbeat = null;
    }
    if (currentLockedCaseId && currentLockedCaseId !== caseId && currentCaseLockToken) {
        const prevId = currentLockedCaseId;
        currentLockedCaseId = null;
        currentCaseLockToken = null;
        fetch(`${BASE_URL}/api/v1/locks/ALERT/${prevId}`, {
            method: 'DELETE',
            headers: getAuthHeaders()
        }).catch(() => {});
    }
    const banner = document.getElementById('case-lock-banner');
    const textEl = document.getElementById('case-lock-status-text');
    const timerEl = document.getElementById('case-lock-timer');
    const forceBtn = document.getElementById('btn-force-unlock');

    try {
        const res = await fetch(`${BASE_URL}/api/v1/locks/ALERT/${caseId}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
            body: JSON.stringify({ ttl_seconds: 300 })
        });
        if (reqSeq !== caseLockReqSeq) {
            if (res.ok) {
                fetch(`${BASE_URL}/api/v1/locks/ALERT/${caseId}`, {
                    method: 'DELETE',
                    headers: getAuthHeaders()
                }).catch(() => {});
            }
            return;
        }

        if (res.status === 409) {
            const data = await res.json();
            if (reqSeq !== caseLockReqSeq) return;
            _handleCaseLockConflict(data, banner, textEl, timerEl, forceBtn);
        } else if (res.ok) {
            const data = await res.json();
            if (reqSeq !== caseLockReqSeq) {
                fetch(`${BASE_URL}/api/v1/locks/ALERT/${caseId}`, {
                    method: 'DELETE',
                    headers: getAuthHeaders()
                }).catch(() => {});
                return;
            }
            _handleCaseLockAcquired(data, banner, textEl, timerEl, forceBtn, caseId, reqSeq);
        }
    } catch (e) {
        console.warn('Case lock acquisition error:', e);
    }
}

window.addEventListener('pagehide', () => {
    if (currentLockedCaseId && currentCaseLockToken) {
        fetch(`${BASE_URL}/api/v1/locks/ALERT/${currentLockedCaseId}`, {
            method: 'DELETE',
            keepalive: true,
            credentials: 'include',
            headers: getAuthHeaders()
        }).catch(() => {});
    }
});

async function forceUnlockCurrentCase() {
    if (!activeAlertId) return;
    const confirmed = await window.SentinelDialog.confirm(
        'Force break lock on this case? This action is recorded in the permanent audit trail.',
        { title: 'Force Break Case Lock', danger: true, confirmText: 'Break Lock' }
    );
    if (!confirmed) return;
    try {
        const res = await fetch(`${BASE_URL}/api/v1/locks/ALERT/${activeAlertId}?force=true`, {
            method: 'DELETE',
            headers: getAuthHeaders()
        });
        if (res.ok) {
            window.SentinelDialog.toast('Lock broken. Re-acquiring lease...', 'success');
            void acquireCaseLock(activeAlertId);
        }
    } catch (e) {
        await window.SentinelDialog.alert('Failed to force unlock: ' + e.message, { title: 'Unlock Failed' });
    }
}

// Selecting a case to open Case Investigation Cockpit
function _updateCaseQueueAndTopbar(alert, fullCaseId) {
    const railItems = document.querySelectorAll('#queue-rail-items .queue-item');
    railItems.forEach(el => {
        if (el.dataset.id === alert.alert_id) {
            el.classList.add('current');
        } else {
            el.classList.remove('current');
        }
    });

    const activeCases = activeAlerts.filter(a => a.status === 'NEW' || a.status === 'OPEN' || a.status === 'ESCALATED');
    const casesToCount = activeCases.length > 0 ? activeCases : activeAlerts;
    const caseIdx = casesToCount.findIndex(a => a.alert_id === alert.alert_id);
    const posEl = document.getElementById('queue-position-display');
    if (posEl && caseIdx !== -1) {
        posEl.innerText = `Case ${caseIdx + 1} of ${casesToCount.length} in queue`;
    }

    const topbarId = document.getElementById('topbar-case-id');
    if (topbarId) topbarId.innerText = `CASE #${fullCaseId}`;

    const topbarCrumb = document.getElementById('topbar-case-crumb');
    if (topbarCrumb) {
        const ruleFormatted = alert.rule_name ? alert.rule_name.replaceAll('_', ' ') : 'Structuring';
        const channelFormatted = alert.channel || 'Wire Transfer';
        const openTime = alert.created_at ? new Date(alert.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '09:14';
        topbarCrumb.innerText = `${ruleFormatted} · ${channelFormatted} · Opened ${openTime} today`;
    }
}

function _updateEvidencePaneAndKpis(alert, riskScore, riskClass, firedRulesCount) {
    const txnTitle = document.getElementById('evidence-txn-title');
    if (txnTitle) txnTitle.innerText = alert.title || `Transaction ${alert.alert_id}`;

    const txnSub = document.getElementById('evidence-txn-sub');
    if (txnSub) {
        const sender = alert.transaction?.sender || 'Unknown';
        const senderAcct = alert.transaction?.sender_account || '****4821';
        const timeFormatted = alert.transaction?.timestamp ? new Date(alert.transaction.timestamp).toLocaleTimeString() : '08:52:14';
        txnSub.innerText = `Sender: ${sender} · Account ${senderAcct} · Received ${timeFormatted} today`;
    }

    const riskBadge = document.getElementById('evidence-risk-badge');
    if (riskBadge) {
        riskBadge.className = `risk-badge ${riskClass}`;
        riskBadge.innerText = `● Risk ${riskScore} / 100`;
    }

    const amountVal = alert.transaction?.amount ?? 9480;
    const amtEl = document.getElementById('txn-amount');
    if (amtEl) amtEl.innerText = `$${Number(amountVal).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

    const threshEl = document.getElementById('txn-threshold');
    if (threshEl) threshEl.innerText = alert.threshold_proximity || '98.7%';

    const chanEl = document.getElementById('txn-channel');
    if (chanEl) chanEl.innerText = alert.channel || 'Wire — SWIFT';

    const jurisEl = document.getElementById('txn-jurisdiction');
    if (jurisEl) jurisEl.innerText = alert.counterparty_jurisdiction || '🇰🇾 KY';

    const prior30dEl = document.getElementById('txn-prior-30d');
    if (prior30dEl) prior30dEl.innerText = alert.prior_30d_txns !== undefined ? alert.prior_30d_txns : 6;

    const tenureEl = document.getElementById('txn-tenure');
    if (tenureEl) tenureEl.innerText = alert.account_tenure || '14 mo';

    const rulesCountEl = document.getElementById('txn-rules-count');
    if (rulesCountEl) rulesCountEl.innerText = firedRulesCount;

    const modelEl = document.getElementById('txn-model');
    if (modelEl) modelEl.innerText = alert.model_version || 'Production RBA';
}

function _updateTriggeredRulesAndShap(alert, firedRulesCount) {
    const rulesHint = document.getElementById('rules-count-hint');
    if (rulesHint) rulesHint.innerText = `${firedRulesCount} rule${firedRulesCount === 1 ? '' : 's'} evaluated`;

    const rulesList = document.getElementById('evidence-rule-list');
    if (rulesList) {
        const rules = (alert.rules_triggered?.length > 0)
            ? alert.rules_triggered
            : [{ code: (alert.rule_name || 'COMPLIANCE_ALERT').replaceAll('_', ' '), desc: `— Flagged by transaction monitoring engine (${alert.threat_level || 'STANDARD'})` }];
        rulesList.innerHTML = rules.map(r => `
            <div class="rule-row ${r.critical ? 'critical' : ''}">
                <span class="rname">${_esc(r.code || r.name || 'RULE')}</span>
                <span class="rdesc">${_esc(r.desc || r.description || '')}</span>
            </div>
        `).join('');
    }

    void loadGraphData(alert.alert_id, alert);

    const shapList = document.getElementById('inbox-shap-list');
    if (shapList && alert.explainability?.attributions) {
        shapList.innerHTML = '';
        const attributions = alert.explainability.attributions;
        Object.keys(attributions).forEach(key => {
            const score = attributions[key];
            const isPositive = score >= 0;
            const absoluteScore = Math.abs(score);
            const percentage = Math.round(absoluteScore * 100);
            const shapItem = document.createElement('div');
            shapItem.className = 'shap-item';

            const barColor = isPositive ? 'var(--risk-high)' : 'var(--risk-low)';
            const signText = isPositive ? '+' : '-';

            shapItem.innerHTML = `
                <div class="shap-header">
                    <span style="text-transform: capitalize;">${_esc(key.replaceAll('_', ' '))} Impact</span>
                    <span style="color: ${barColor}; font-weight: 600;">${signText}${percentage}% weighting</span>
                </div>
                <div class="shap-bar-bg">
                    <div class="shap-bar-fill" style="width: ${Math.min(100, Math.max(0, percentage))}%; background-color: ${barColor};"></div>
                </div>
            `;
            shapList.appendChild(shapItem);
        });
    }

function renderActiveAlertRawJson(alertObj) {
    const rawPre = document.getElementById('evidence-raw-json');
    if (!rawPre) return;
    const target = alertObj || (typeof activeAlerts !== 'undefined' ? activeAlerts.find(a => a.alert_id === activeAlertId) : null);
    rawPre.textContent = target ? JSON.stringify(target, null, 2) : '';
}

const rawPanel = document.getElementById('tab-content-raw');
if (rawPanel && rawPanel.style.display !== 'none') {
    renderActiveAlertRawJson(alert);
} else {
    const rawPre = document.getElementById('evidence-raw-json');
    if (rawPre) rawPre.textContent = '';
}
}

function _renderEntityKyc(entity) {
    if (!entity) return;
    const kycName = document.getElementById('ctx-kyc-name');
    if (kycName) kycName.innerText = entity.name || '—';

    const kycTenure = document.getElementById('ctx-kyc-tenure');
    if (kycTenure) kycTenure.innerText = entity.customer_since || '—';

    const kycOcc = document.getElementById('ctx-kyc-occupation');
    if (kycOcc) kycOcc.innerText = entity.occupation || '—';

    const kycPep = document.getElementById('ctx-kyc-pep');
    if (kycPep) kycPep.innerText = entity.pep || '—';

    const kycSanc = document.getElementById('ctx-kyc-sanctions');
    if (kycSanc) kycSanc.innerText = entity.sanctions || '—';

    const kycMed = document.getElementById('ctx-kyc-media');
    if (kycMed) kycMed.innerText = entity.adverse_media || '—';
}

function _renderLinkedEntitiesList(linkedList) {
    const entitiesCount = document.getElementById('ctx-entities-count');
    const entitiesList = document.getElementById('ctx-entities-list');
    // Deduplicate identical counterparty entries
    const seen = new Set();
    const deduped = (linkedList || []).filter(e => {
        const key = `${e.account_number || ''}|${e.name || ''}|${e.relation || ''}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
    if (entitiesCount) entitiesCount.innerText = deduped.length;
    if (!entitiesList) return;

    if (deduped.length === 0) {
        entitiesList.innerHTML = '<div style="font-size:12px; color:var(--ink-soft); padding:8px 0;">No direct counterparties recorded.</div>';
        return;
    }
    entitiesList.innerHTML = deduped.map(e => `
        <div class="entity-card">
            <div class="entity-avatar" style="${e.high_risk ? 'background:var(--risk-high-bg); color:var(--risk-high);' : ''}">${_esc(e.avatar || String(e.name || '').slice(0, 2).toUpperCase())}</div>
            <div>
                <div class="entity-name">${_esc(e.name)}</div>
                <div class="entity-meta">${_esc(e.relation)}</div>
            </div>
        </div>
    `).join('');
}

function _updateContextKycAndEntities(alert, riskScore) {
    const gaugeScore = document.getElementById('ctx-risk-score');
    if (gaugeScore) gaugeScore.innerText = riskScore;

    const gaugeLabel = document.getElementById('ctx-risk-label');
    if (gaugeLabel) {
        const threat = _esc(alert.threat_level || 'HIGH');
        const ruleFormatted = _esc((alert.rule_name || 'RULES').replaceAll('_', ' '));
        gaugeLabel.innerHTML = `FATF Risk-Based Composite<br><span style="font-weight:600;">${threat}</span> Priority · ${ruleFormatted}`;
    }

    _renderEntityKyc(alert.entity);
    _renderLinkedEntitiesList(alert.linked_entities || []);

    const priorCount = document.getElementById('ctx-prior-alerts-count');
    const priorList = document.getElementById('ctx-prior-alerts-list');
    if (alert.prior_alerts) {
        if (priorCount) priorCount.innerText = alert.prior_alerts.length;
        if (priorList) {
            if (alert.prior_alerts.length === 0) {
                priorList.innerHTML = '<div style="font-size:12px; color:var(--ink-soft); padding:6px 0;">No prior alerts recorded in 12 mo.</div>';
            } else {
                priorList.innerHTML = alert.prior_alerts.map(pa => {
                    const title = _esc(pa.title || '');
                    const dateStr = _esc(pa.date || '');
                    const rawStatus = String(pa.status || '');
                    const statusClass = rawStatus.replace(/[^a-zA-Z0-9_-]/g, '').toLowerCase();
                    const statusLabel = _esc(rawStatus.toUpperCase());
                    return `
                    <div class="alert-item">
                        <span>${title}</span>
                        <span class="adate">${dateStr} <span class="status-pill ${statusClass}">${statusLabel}</span></span>
                    </div>`;
                }).join('');
            }
        }
    }
}

// Active AbortController to prevent stale race conditions on rapid case switching
let activeCaseAbortController = null;

// Selecting a case to open Case Investigation Cockpit
function selectCase(id) {
    if (activeCaseAbortController) {
        activeCaseAbortController.abort();
    }
    activeCaseAbortController = new AbortController();
    const signal = activeCaseAbortController.signal;

    activeAlertId = id;
    const alert = activeAlerts.find(a => a.alert_id === id) || activeAlerts[0];
    if (!alert) return;

    const shortId = alert.short_id || (alert.alert_id.includes('-') ? alert.alert_id.split('-').pop() : alert.alert_id.slice(-4));
    const fullCaseId = alert.alert_id.startsWith('aml-') ? alert.alert_id.toUpperCase() : `AML-2026-${shortId}`;

    _updateCaseQueueAndTopbar(alert, fullCaseId);
    void acquireCaseLock(alert.alert_id);

    const rawAiScore = (alert.ai_risk_score !== undefined && alert.ai_risk_score !== null && !Number.isNaN(alert.ai_risk_score)) ? Number(alert.ai_risk_score) : 0;
    const riskScore = Math.min(Math.max(Math.round(rawAiScore * 100), 0), 100);
    const riskClass = getAlertRiskClass(alert);

    const firedRulesCount = alert.rules_triggered?.length ?? alert.rules_triggered_count ?? 0;

    _updateEvidencePaneAndKpis(alert, riskScore, riskClass, firedRulesCount);
    _updateTriggeredRulesAndShap(alert, firedRulesCount);
    _updateContextKycAndEntities(alert, riskScore);

    loadInboxTableHighlights(id);
    log(`Cockpit Active: Inspecting Case #${shortId} (${alert.entity ? alert.entity.name : 'Unknown'})`, 'info');
    void fetchAndRenderAlertDetails(id, alert, signal);
}

function _renderKycSnapshotDetails(entity) {
    if (!entity) return;
    const kycName = document.getElementById('ctx-kyc-name');
    if (kycName) kycName.innerText = entity.name || '—';

    const kycTenure = document.getElementById('ctx-kyc-tenure');
    if (kycTenure) {
        kycTenure.innerText = entity.customer_since ? formatTenure(entity.customer_since) : '—';
    }

    const kycOcc = document.getElementById('ctx-kyc-occupation');
    if (kycOcc) kycOcc.innerText = entity.risk_tier ? `${entity.risk_tier} Risk Account` : '—';

    const kycPep = document.getElementById('ctx-kyc-pep');
    if (kycPep) kycPep.innerText = entity.pep_status || 'Not Screened';

    const kycSanc = document.getElementById('ctx-kyc-sanctions');
    if (kycSanc) kycSanc.innerText = entity.sanctions_status || 'Not Screened';

    const kycMed = document.getElementById('ctx-kyc-media');
    if (kycMed) kycMed.innerText = entity.adverse_media_status || 'Not Screened';
}

function _renderPriorAlertsDetails(priorAlerts) {
    if (!priorAlerts) return;
    const priorCount = document.getElementById('ctx-prior-alerts-count');
    const priorList = document.getElementById('ctx-prior-alerts-list');
    if (priorCount) priorCount.innerText = priorAlerts.length;
    if (!priorList) return;

    if (priorAlerts.length === 0) {
        priorList.innerHTML = '<div style="font-size:12px; color:var(--ink-soft); padding:6px 0;">No prior alerts recorded in 12 mo.</div>';
    } else {
        priorList.innerHTML = priorAlerts.map(pa => {
            const ruleText = _esc(String(pa.rule_name || '').replaceAll('_', ' '));
            const dateStr = _esc(new Date(pa.created_at).toLocaleDateString([], { month: 'short', day: 'numeric' }));
            const rawStatus = String(pa.status || '');
            const statusClass = rawStatus.replace(/[^a-zA-Z0-9_-]/g, '').toLowerCase();
            const statusLabel = _esc(rawStatus);
            return `
            <div class="alert-item">
                <span>${ruleText}</span>
                <span class="adate">${dateStr} <span class="status-pill ${statusClass}">${statusLabel}</span></span>
            </div>`;
        }).join('');
    }
}

async function fetchAndRenderAlertDetails(id, alert, signal = undefined) {
    const isUUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);
    if (!isUUID || mockMode) {
        return;
    }

    try {
        const response = await fetch(`${BASE_URL}/api/v1/alerts/${id}/details`, {
            headers: getAuthHeaders(),
            signal
        });
        if (!response.ok) return;
        const details = await response.json();
        if (signal?.aborted) return;

        _renderKycSnapshotDetails(details.entity);

        const prior30dEl = document.getElementById('txn-prior-30d');
        if (details.timeline_30d?.length > 0) {
            renderTransactionTimeline(details.timeline_30d, details.transaction?.id || null);
            if (prior30dEl) prior30dEl.innerText = details.timeline_30d.length;
        } else {
            const track = document.getElementById('evidence-timeline-track');
            const labels = document.getElementById('evidence-timeline-labels') || document.querySelector('.timeline-labels');
            if (track) track.innerHTML = '<div class="timeline-axis"></div>';
            if (labels) labels.innerHTML = '<span>No prior 30-day transactions recorded for this entity.</span>';
            if (prior30dEl) prior30dEl.innerText = '0';
        }

        _renderPriorAlertsDetails(details.prior_alerts || []);

        if (details.linked_entities) {
            activeAlerts = activeAlerts.map(a =>
                a.alert_id === alert.alert_id ? { ...a, linked_entities: details.linked_entities } : a
            );
            _renderLinkedEntitiesList(details.linked_entities);
        }
    } catch (e) {
        if (e?.name === 'AbortError') return;
        console.warn("Could not load enhanced alert details:", e);
    }
}

function navigateToCustomer360() {
    const alert = activeAlerts.find(a => a.alert_id === activeAlertId);
    let customerId = '';
    if (alert?.entity) {
        customerId = alert.entity.account_id || alert.entity.id || '';
    }
    if (!customerId && alert?.transaction) {
        customerId = alert.transaction.sender_account || alert.transaction.sender || '';
    }
    window.location.href = customerId ? `/customers/${encodeURIComponent(customerId)}` : '/customers';
}
window.navigateToCustomer360 = navigateToCustomer360;

function renderTransactionTimeline(history, currentTxnId) {
    const track = document.getElementById('evidence-timeline-track');
    if (!track || !Array.isArray(history) || history.length === 0) return;

    // Reset axis and dynamically inject points
    track.innerHTML = '<div class="timeline-axis"></div>';

    const now = Date.now();
    const windowStart = now - (30 * 86400 * 1000);
    const windowEnd = now;

    history.forEach(tx => {
        const txTime = new Date(tx.timestamp).getTime();
        let pct = Math.round(((txTime - windowStart) / (windowEnd - windowStart)) * 100);
        pct = Math.max(3, Math.min(97, pct));

        const pt = document.createElement('div');
        const isFlagged = tx.is_flagged || (currentTxnId && tx.id === currentTxnId);
        pt.className = isFlagged ? 'timeline-point highlight' : 'timeline-point';
        pt.style.left = `${pct}%`;

        if (!isFlagged) {
            pt.style.background = tx.amount > 10000 ? '#C98A2E' : '#B8B1A0';
        }

        const dateStr = new Date(tx.timestamp).toLocaleDateString([], { month: 'short', day: 'numeric' });
        const amtStr = '$' + Number(tx.amount).toLocaleString(undefined, { minimumFractionDigits: 2 });
        pt.title = `${dateStr} - ${amtStr} (${tx.status || 'INGESTED'})`;
        track.appendChild(pt);
    });

    const labelsWrap = document.querySelector('.timeline-labels');
    if (labelsWrap) {
        const d30 = new Date(windowStart).toLocaleDateString([], { month: 'short', day: 'numeric' });
        const d20 = new Date(windowStart + 10 * 86400 * 1000).toLocaleDateString([], { month: 'short', day: 'numeric' });
        const d10 = new Date(windowStart + 20 * 86400 * 1000).toLocaleDateString([], { month: 'short', day: 'numeric' });
        labelsWrap.innerHTML = `
            <span>${d30}</span>
            <span>${d20}</span>
            <span>${d10}</span>
            <span>Today</span>
        `;
    }
}

function loadInboxTableHighlights(id) {
    const tbody = document.getElementById('inbox-tbody');
    if (!tbody) return;
    const activeCases = activeAlerts.filter(a => a.status === 'NEW' || a.status === 'OPEN');
    Array.from(tbody.children).forEach((tr, index) => {
        if (activeCases[index] && activeCases[index].alert_id === id) {
            tr.classList.add('active');
        } else {
            tr.classList.remove('active');
        }
    });
}

async function loadGraphData(alertId, alert) {
    const isUUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(alertId);
    if (mockMode || !isUUID) {
        renderMockGraph(alert);
        return;
    }

    try {
        const response = await fetch(`${BASE_URL}/api/v1/alerts/${alertId}/graph`, {
            headers: getAuthHeaders(),
            signal: activeCaseAbortController ? activeCaseAbortController.signal : undefined
        });
        if (!response.ok) throw new Error(`Graph data request failed with HTTP ${response.status}`);
        const graphData = await response.json();
        renderVisNetworkGraph(graphData, alert);
    } catch (e) {
        if (e?.name === 'AbortError') return;
        log(`Failed to fetch graph data: ${e.message}.`, 'warn');
        renderVisNetworkGraph({ nodes: [], edges: [] }, alert);
    }
}

// ── Interactive Vis.js Force-Directed Graph Rendering ─────────────────────────
let _visRetryCount = 0;
let _visPendingByTarget = {};
let _visThemeListenerBound = false;
let visFullNetworkInstance = null;
function renderVisNetworkGraph(graphData, alert, targetContainerId = 'vis-graph-container') {
    const container = document.getElementById(targetContainerId);
    if (!container) return;
    _visPendingByTarget[targetContainerId] = { graphData, alert };

    if (typeof vis === 'undefined' || !vis.DataSet || !vis.Network) {
        if (_visRetryCount < 10) {
            _visRetryCount++;
            setTimeout(() => {
                const pending = _visPendingByTarget[targetContainerId];
                if (pending) renderVisNetworkGraph(pending.graphData, pending.alert, targetContainerId);
            }, 200);
            return;
        }
        // Fallback: Render informative SVG state when external library fails or is delayed
        container.innerHTML = `
            <div style="display:flex; flex-direction:column; align-items:center; justify-content:center; height:100%; color:var(--ink-soft); font-size:12px; text-align:center; padding:16px;">
                <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="opacity:0.6; margin-bottom:8px;">
                    <circle cx="18" cy="5" r="3"></circle>
                    <circle cx="6" cy="12" r="3"></circle>
                    <circle cx="18" cy="19" r="3"></circle>
                    <line x1="8.59" y1="13.51" x2="15.42" y2="17.49"></line>
                    <line x1="15.41" y1="6.51" x2="8.59" y2="10.49"></line>
                </svg>
                <div style="font-weight:600; color:var(--ink); margin-bottom:4px;">Network Topology Canvas Standby</div>
                <div style="font-size:11px; max-width:280px; margin-bottom:10px;">Graph rendering engine connecting or delayed by network filter.</div>
                <button class="topbar-btn" onclick="_visRetryCount=0; const p=(window._visPendingByTarget||{})['${targetContainerId}']; renderVisNetworkGraph(p?.graphData || window._lastGraphData || {}, p?.alert || null, '${targetContainerId}');" style="border:1px solid var(--panel-edge); padding:4px 10px; border-radius:4px; font-size:11px; cursor:pointer;">
                    Retry Connection
                </button>
            </div>
        `;
        return;
    }
    window._visPendingByTarget = _visPendingByTarget;
    _visRetryCount = 0;
    window._lastGraphData = graphData;

    const rawNodes = graphData.nodes || [];
    const rawEdges = graphData.edges || [];

    if (rawNodes.length === 0) {
        container.innerHTML = `
            <div style="display:flex; flex-direction:column; align-items:center; justify-content:center; height:100%; color:var(--ink-soft); font-size:12px; text-align:center; padding:16px;">
                <div style="font-weight:600; color:var(--ink); margin-bottom:4px;">No Connected Graph Topology Found</div>
                <div style="font-size:11px; max-width:280px;">No multi-hop relationships are currently indexed for this alert in Neo4j/PostgreSQL.</div>
            </div>
        `;
        return;
    }

    const senderAcc = alert?.transaction?.sender || 'ACC-4821-S';
    const receiverAcc = alert?.transaction?.receiver || 'ACC-9901-R';

    const visNodes = rawNodes.map(n => {
        let color = '#3d6b99';
        let shape = 'dot';
        let size = 18;

        if (n.type === 'Account') {
            if (n.label === senderAcc) {
                color = '#3b82f6';
                size = 22;
            } else if (n.label === receiverAcc) {
                color = '#dc2626';
                size = 22;
            } else {
                color = '#64748b';
            }
        } else if (n.type === 'Company') {
            color = '#d97706';
            shape = 'diamond';
            size = 20;
        } else if (n.type === 'Person') {
            color = '#10b981';
            shape = 'star';
            size = 20;
        }

        const isDarkTheme = document.documentElement.dataset.theme === 'dark';
        const nodeFontColor = isDarkTheme ? '#e2e8f0' : '#1e293b';
        const nodeBorderColor = isDarkTheme ? '#0f172a' : '#ffffff';
        return {
            id: n.id,
            label: n.label.length > 15 ? n.label.substring(0, 12) + '...' : n.label,
            title: `${n.type}: ${n.label}`,
            color: { background: color, border: nodeBorderColor, highlight: { background: '#f59e0b', border: nodeBorderColor } },
            shape: shape,
            size: size,
            font: { color: nodeFontColor, size: 11, face: 'Inter, system-ui, sans-serif' },
            nodeData: n
        };
    });

    const isDarkTheme = document.documentElement.dataset.theme === 'dark';
    const edgeFontColor = isDarkTheme ? '#94a3b8' : '#475569';
    const visEdges = rawEdges.map(e => {
        let color = '#94a3b8';
        let width = 2;
        let dashes = false;

        if (e.type === 'TRANSFERS_TO') {
            const amt = e.properties.amount || 0;
            color = amt > 10000 ? '#dc2626' : '#3b82f6';
            width = amt > 10000 ? 3 : 2;
        } else if (e.type === 'BELONGS_TO' || e.type === 'OWNS_UBO') {
            color = '#10b981';
            dashes = true;
        }

        return {
            from: e.source,
            to: e.target,
            label: e.type,
            color: { color: color },
            width: width,
            dashes: dashes,
            arrows: { to: { enabled: true, scaleFactor: 0.6 } },
            font: { size: 9, align: 'middle', color: edgeFontColor, face: 'Inter, system-ui, sans-serif' }
        };
    });

    const data = {
        nodes: new vis.DataSet(visNodes),
        edges: new vis.DataSet(visEdges)
    };

    const options = {
        physics: {
            barnesHut: { gravitationalConstant: -3000, centralGravity: 0.3, springLength: 95 },
            stabilization: { iterations: 80 }
        },
        interaction: { hover: true, zoomView: true, dragView: true }
    };

    if (!_visThemeListenerBound) {
        _visThemeListenerBound = true;
        window.addEventListener('sentinel:theme-change', () => {
            Object.entries(_visPendingByTarget).forEach(([cid, pending]) => {
                const el = document.getElementById(cid);
                if (el && el.offsetParent !== null && pending?.graphData) {
                    renderVisNetworkGraph(pending.graphData, pending.alert, cid);
                }
            });
        });
    }

    let activeInstance;
    if (targetContainerId === 'vis-graph-full-container') {
        if (visFullNetworkInstance) visFullNetworkInstance.destroy();
        visFullNetworkInstance = new vis.Network(container, data, options);
        activeInstance = visFullNetworkInstance;
    } else {
        if (visNetworkInstance) visNetworkInstance.destroy();
        visNetworkInstance = new vis.Network(container, data, options);
        activeInstance = visNetworkInstance;
    }

    activeInstance.on('selectNode', (params) => {
        const selectedId = params.nodes[0];
        const targetNode = visNodes.find(n => n.id === selectedId);
        if (targetNode) {
            showNodeDetails(targetNode.nodeData);
        }
    });

    activeInstance.on('doubleClick', (params) => {
        if (params.nodes && params.nodes.length > 0) {
            void expandGraphNode(params.nodes[0]);
        }
    });
}

function zoomVisGraph(scaleFactor) {
    if (!visNetworkInstance) return;
    const currentScale = visNetworkInstance.getScale();
    visNetworkInstance.moveTo({ scale: currentScale * scaleFactor, animation: { duration: 300 } });
}

function fitVisGraph() {
    if (!visNetworkInstance) return;
    visNetworkInstance.fit({ animation: { duration: 400 } });
}

async function expandSelectedGraphNode() {
    if (!visNetworkInstance) return;
    const selectedNodes = visNetworkInstance.getSelectedNodes();
    if (selectedNodes.length === 0) {
        await window.SentinelDialog.alert('Please click a node in the graph map first to select it for expansion.');
        return;
    }
    await expandGraphNode(selectedNodes[0]);
}

async function expandGraphNode(nodeId) {
    log(`Expanding 2-hop graph topology for node: ${nodeId}...`, 'info');
    if (mockMode) {
        log(`Mock network expansion active for node ${nodeId}.`, 'info');
        return;
    }
    try {
        const response = await fetch(`${BASE_URL}/api/v1/network/expand/${encodeURIComponent(nodeId)}`, {
            headers: getAuthHeaders()
        });
        if (!response.ok) throw new Error(`Network expand request failed with HTTP ${response.status}`);
        const expandedData = await response.json();
        const alert = activeAlerts.find(a => a.alert_id === activeAlertId) || activeAlerts[0] || null;
        renderVisNetworkGraph(expandedData, alert);
        log(`Successfully expanded 2-hop network graph around node ${nodeId}.`, 'success');
    } catch (e) {
        log(`Failed to expand graph node ${nodeId}: ${e.message}`, 'warn');
    }
}

function showNodeDetails(node) {
    const detailsDiv = document.getElementById('graph-node-details');
    const labelSpan = document.getElementById('selected-node-label');
    detailsDiv.style.display = 'block';

    const safeType = _esc(node.type || 'Entity');
    const safeLabel = _esc(node.label || '');
    const props = node.properties || {};
    let detailText = `<strong>${safeType} Node:</strong> ${safeLabel}`;
    if (node.type === 'Account') {
        const risk = props.risk_score ? `${Math.round(Number(props.risk_score) * 100)}%` : '0%';
        detailText += ` (Risk Score: ${_esc(risk)}, Status: ${_esc(props.status || 'ACTIVE')})`;
    } else if (node.type === 'Company') {
        detailText += ` (Reg Num: ${_esc(props.registration_number || 'N/A')})`;
    } else if (node.type === 'Person') {
        detailText += ` (Tax ID: ${_esc(props.tax_id || 'N/A')})`;
    }

    labelSpan.innerHTML = detailText;
    log(`Inspected graph node: ${node.label}`, 'info');
}

function renderMockGraph(alert) {
    const sender = alert?.transaction?.sender || "ACC-4821-S";
    const receiver = alert?.transaction?.receiver || "ACC-9901-R";
    const connected = alert?.entity?.connected || "Harlow Kane Ltd";
    const name = alert?.entity?.name || "Tobias M. Varga";
    const amount = alert?.transaction?.amount || "$9,480.00";

    const mockData = {
        nodes: [
            { id: "s", label: sender, type: "Account", properties: { risk_score: 0.10, status: "ACTIVE" } },
            { id: "r", label: receiver, type: "Account", properties: { risk_score: 0.92, status: "ACTIVE" } },
            { id: "c", label: connected, type: "Company", properties: { registration_number: "KY-77291-OFFSHORE" } },
            { id: "p1", label: name, type: "Person", properties: { tax_id: "KYC-VERIFIED-7881" } }
        ],
        edges: [
            { source: "s", target: "r", type: "TRANSFERS_TO", properties: { amount: amount } },
            { source: "s", target: "c", type: "BELONGS_TO" },
            { source: "p1", target: "c", type: "OWNS_UBO", properties: { percentage: 60.0 } }
        ]
    };
    renderVisNetworkGraph(mockData, alert);
}

async function assignCaseToOfficer(officerUsername) {
    if (!activeAlertId) return;
    try {
        const response = await fetch(`${BASE_URL}/api/v1/alerts/${activeAlertId}/assign`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...getAuthHeaders()
            },
            body: JSON.stringify({ officer_username: officerUsername })
        });
        if (response.status === 401) {
            await logout();
            return;
        }
        if (!response.ok) throw new Error(`Case assignment request failed with HTTP ${response.status}`);
        const res = await response.json();
        log(`Case ${activeAlertId.substring(0, 8)} assigned to officer: ${res.assigned_officer}`, 'success');
        void loadAlerts();
        void loadDashboardAnalytics();
    } catch (e) {
        log(`Failed to assign case officer: ${e.message}`, 'warn');
    }
}

// Case action resolutions in 3-Pane Cockpit
function setActionButtonsLoading(targetBtns, loadingText = 'Processing...') {
    const actionBtns = [
        document.getElementById('btn-approve-case'),
        document.getElementById('btn-escalate-case'),
        document.getElementById('btn-block-case'),
        document.getElementById('mobile-btn-approve-case'),
        document.getElementById('mobile-btn-escalate-case'),
        document.getElementById('mobile-btn-block-case')
    ].filter(Boolean);

    const originalContents = new Map();
    targetBtns.forEach(btn => {
        originalContents.set(btn, btn.innerHTML);
        btn.innerHTML = `<i data-lucide="loader-2" class="spin" style="width:14px;height:14px;"></i> <span>${_esc(loadingText)}</span>`;
        btn.classList.add('btn-loading');
        if (window.lucide) lucide.createIcons({ root: btn });
    });

    actionBtns.forEach(b => {
        b.disabled = true;
        b.style.opacity = '0.5';
        b.style.pointerEvents = 'none';
    });

    return function restoreActionButtons() {
        targetBtns.forEach(btn => {
            if (originalContents.has(btn)) {
                btn.innerHTML = originalContents.get(btn);
            }
            btn.classList.remove('btn-loading');
            if (window.lucide) lucide.createIcons({ root: btn });
        });
        actionBtns.forEach(b => {
            b.disabled = false;
            b.style.opacity = '1';
            b.style.pointerEvents = 'auto';
        });
    };
}

function getCaseJustification(action, defaultJustification = '') {
    const noteInput = document.getElementById('inbox-justification');
    const mobileNoteInput = document.getElementById('mobile-inbox-justification');
    const noteText = noteInput?.value?.trim() || mobileNoteInput?.value?.trim() || '';
    if (noteText) return noteText;

    if (action === 'CLOSE_FALSE_POSITIVE') {
        return "Legitimate customer activity verified per standard customer profile and counterparty review.";
    }
    if (action === 'CLOSE_SAR') {
        return "SAR Filing initiated: Transaction meets suspicious activity threshold due to structuring and high-risk counterparty jurisdiction.";
    }
    return defaultJustification;
}

function clearCaseJustificationInputs() {
    const noteInput = document.getElementById('inbox-justification');
    const mobileNoteInput = document.getElementById('mobile-inbox-justification');
    if (noteInput) noteInput.value = '';
    if (mobileNoteInput) mobileNoteInput.value = '';
}

async function submitCaseResolutionApi(alertId, action, justification) {
    const response = await fetch(`${BASE_URL}/api/v1/alerts/${alertId}/action`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            ...getAuthHeaders()
        },
        body: JSON.stringify({
            action: action,
            justification: justification,
            sar_xml_generate: action === 'CLOSE_SAR'
        })
    });

    if (response.status === 401) {
        await logout();
        return null;
    }

    if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.detail || `Server returned HTTP ${response.status}`);
    }
    return await response.json();
}

async function submitCaseEscalationApi(alertId, justification) {
    const response = await fetch(`${BASE_URL}/api/v1/alerts/${alertId}/escalate`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            ...getAuthHeaders()
        },
        body: JSON.stringify({ justification: justification })
    });

    if (response.status === 401) {
        await logout();
        return null;
    }

    if (!response.ok) {
        const errData = await response.json().catch(() => ({}));
        throw new Error(errData.detail || `Server returned HTTP ${response.status}`);
    }
    return await response.json();
}

async function resolveCurrentCase(action) {
    if (!activeAlertId) return;
    const alert = activeAlerts.find(a => a.alert_id === activeAlertId);
    if (!alert) return;

    const justification = getCaseJustification(action);
    const shortId = alert.short_id || (alert.alert_id.includes('-') ? alert.alert_id.split('-').pop() : alert.alert_id.slice(-4));
    const actionLabel = action === 'CLOSE_SAR' ? 'FLAG SAR & RESTRICT' : 'DISMISS ALERT (FALSE POSITIVE)';
    log(`Submitting resolution: ${actionLabel} for Case #${shortId}...`, 'info');

    const targetBtns = (action === 'CLOSE_FALSE_POSITIVE')
        ? [document.getElementById('btn-approve-case'), document.getElementById('mobile-btn-approve-case')].filter(Boolean)
        : [document.getElementById('btn-block-case'), document.getElementById('mobile-btn-block-case'), document.getElementById('btn-confirm-sar-submit')].filter(Boolean);

    const restoreActionButtons = setActionButtonsLoading(targetBtns, 'Processing...');

    const targetId = alert.alert_id;
    const prevStatus = alert.status;
    try {
        if (mockMode) {
            activeAlerts = activeAlerts.map(a => a.alert_id === targetId ? { ...a, status: action } : a);
            log(`Case #${shortId} successfully resolved: ${action}`, 'success');
            clearCaseJustificationInputs();
            renderQueueRail();
            navigateQueue(1);
            return;
        }

        // Optimistic UI update with instant queue feedback + atomic rollback on server error
        activeAlerts = activeAlerts.map(a => a.alert_id === targetId ? { ...a, status: action } : a);
        renderQueueRail();
        if (window.SentinelUX && typeof window.SentinelUX.announce === 'function') {
            window.SentinelUX.announce(`Saving resolution for Case #${shortId}…`, 'polite');
        }

        const res = await submitCaseResolutionApi(targetId, action, justification);
        if (!res) {
            activeAlerts = activeAlerts.map(a => a.alert_id === targetId ? { ...a, status: prevStatus } : a);
            renderQueueRail();
            return;
        }

        const nextStatus = res.status || action;
        activeAlerts = activeAlerts.map(a => a.alert_id === targetId ? { ...a, status: nextStatus } : a);
        if (window.SentinelQuery) {
            window.SentinelQuery.invalidateQueries(['alerts']);
            window.SentinelQuery.invalidateQueries(['metrics']);
        }
        log(`Case #${shortId} closed: ${nextStatus}`, 'success');
        if (window.SentinelDialog && typeof window.SentinelDialog.toast === 'function') {
            window.SentinelDialog.toast(`Case #${shortId} updated (${nextStatus}).`, { variant: 'success' });
        }
        clearCaseJustificationInputs();
        renderQueueRail();
        navigateQueue(1);
    } catch (e) {
        activeAlerts = activeAlerts.map(a => a.alert_id === alert.alert_id ? { ...a, status: prevStatus } : a);
        renderQueueRail();
        const friendly = window.SentinelApi ? window.SentinelApi.formatError(e) : (e.message || 'Unable to save case resolution.');
        log(`Failed to resolve case #${shortId} on server: ${friendly}`, 'err');
        if (window.SentinelDialog && typeof window.SentinelDialog.toast === 'function') {
            window.SentinelDialog.toast(friendly, {
                variant: 'error',
                durationMs: 7000,
                actionLabel: 'Retry',
                onAction: () => { void resolveCurrentCase(action); },
            });
        }
    } finally {
        restoreActionButtons();
    }
}

async function escalateCurrentCase() {
    if (!activeAlertId) return;
    const alert = activeAlerts.find(a => a.alert_id === activeAlertId);
    if (!alert) return;

    const justification = getCaseJustification('ESCALATE', "Case escalated to Senior Compliance Committee for enhanced due diligence (EDD).");
    const shortId = alert.short_id || (alert.alert_id.includes('-') ? alert.alert_id.split('-').pop() : alert.alert_id.slice(-4));
    log(`Escalating Case #${shortId} to Senior Review Committee...`, 'info');

    const targetBtns = [document.getElementById('btn-escalate-case'), document.getElementById('mobile-btn-escalate-case')].filter(Boolean);
    const restoreActionButtons = setActionButtonsLoading(targetBtns, 'Escalating...');
    const prevStatus = alert.status;

    try {
        if (mockMode) {
            alert.status = 'ESCALATED';
            clearCaseJustificationInputs();
            log(`Case #${shortId} status updated: ESCALATED`, 'success');
            renderQueueRail();
            navigateQueue(1);
            return;
        }

        // Optimistic UI update with atomic rollback on server error
        alert.status = 'ESCALATED';
        renderQueueRail();

        const res = await submitCaseEscalationApi(activeAlertId, justification);
        if (!res) {
            alert.status = prevStatus;
            renderQueueRail();
            return;
        }

        clearCaseJustificationInputs();
        log(`Case #${shortId} successfully persisted as ESCALATED in PostgreSQL database.`, 'success');
        if (window.SentinelDialog && typeof window.SentinelDialog.toast === 'function') {
            window.SentinelDialog.toast(`Case #${shortId} escalated for Senior EDD review.`, { variant: 'success' });
        }
        renderQueueRail();
        navigateQueue(1);
    } catch (e) {
        alert.status = prevStatus;
        renderQueueRail();
        const friendly = window.SentinelApi ? window.SentinelApi.formatError(e) : (e.message || 'Unable to escalate case.');
        log(`Failed to escalate case #${shortId}: ${friendly}`, 'err');
        if (window.SentinelDialog && typeof window.SentinelDialog.toast === 'function') {
            window.SentinelDialog.toast(friendly, {
                variant: 'error',
                durationMs: 7000,
                actionLabel: 'Retry',
                onAction: () => { void escalateCurrentCase(); },
            });
        }
    } finally {
        restoreActionButtons();
    }
}

// Backward compatibility alias for resolveInboxCase
async function resolveInboxCase(action) {
    return resolveCurrentCase(action);
}

async function submitSARToFinCEN() {
    if (!activeAlertId) return;
    const sarXml = document.getElementById('inbox-sar-xml').innerText;
    if (!sarXml) {
        await window.SentinelDialog.alert('No generated SAR XML payload found for active case.');
        return;
    }

    log(`Transmitting SAR electronically to U.S. FinCEN BSA E-Filing Gateway for case ${activeAlertId.substring(0, 8)}...`, 'info');

    if (mockMode) {
        const trackingId = `BSA-2026-${100000 + (Date.now() % 900000)}`;
        document.getElementById('fincen-receipt-box').style.display = 'block';
        document.getElementById('fincen-tracking-id-display').innerText = trackingId;
        document.getElementById('fincen-status-display').innerText = 'ACKNOWLEDGED (Sandbox)';
        log(`FinCEN Electronic Submission Receipt Verified: ${trackingId}`, 'success');
        return;
    }

    try {
        const response = await fetch(`${BASE_URL}/api/v1/fincen/sar/submit`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...getAuthHeaders()
            },
            body: JSON.stringify({
                alert_id: activeAlertId,
                sar_xml: sarXml
            })
        });

        if (response.status === 401) {
            await logout();
            return;
        }

        if (!response.ok) throw new Error(`FinCEN submission failed with HTTP ${response.status}`);
        const res = await response.json();

        document.getElementById('fincen-receipt-box').style.display = 'block';
        document.getElementById('fincen-tracking-id-display').innerText = res.fincen_tracking_id;
        document.getElementById('fincen-status-display').innerText = res.status;
        log(`FinCEN Electronic Receipt Ingested: Tracking ID=${res.fincen_tracking_id}, Status=${res.status}`, 'success');

    } catch (e) {
        log(`FinCEN electronic submission API error: ${e.message || 'Please verify transmitter credentials.'}`, 'warn');
    }
}

function generateSARXML(alert, justification) {
    return `<?xml version="1.0" encoding="UTF-8"?>
<SuspiciousActivityReport>
  <Header>
    <FilingAgency>FinCEN</FilingAgency>
    <ReportID>${alert.alert_id}</ReportID>
    <Timestamp>${new Date().toISOString()}</Timestamp>
  </Header>
  <Subject>
    <Name>${alert.entity.name}</Name>
    <Country>${alert.entity.nationality}</Country>
    <Account>${alert.transaction.sender}</Account>
  </Subject>
  <TransactionDetails>
    <Amount>${alert.transaction.amount}</Amount>
    <Receiver>${alert.transaction.receiver}</Receiver>
  </TransactionDetails>
  <ComplianceNotes>
    <RuleTrigger>${alert.rule_name}</RuleTrigger>
    <Justification>${justification}</Justification>
  </ComplianceNotes>
</SuspiciousActivityReport>`;
}

// TAB 3: PHONETIC SANDBOX SCREENING
async function runSandboxScreening(event) {
    event.preventDefault();
    const name = document.getElementById('sandbox-screen-name').value.trim();
    const thresholdVal = Number.parseFloat(document.getElementById('sandbox-screen-threshold').value) / 100;

    log(`Multi-Tier Screening query: Identity="${name}", threshold=${thresholdVal}`, 'info');

    if (mockMode) {
        setTimeout(() => {
            let resultPayload = { match_found: false, sanctions_hit: { match_found: false }, pep_hit: { match_found: false } };
            const normName = name.toLowerCase();
            if (normName.includes('smirnov') || normName.includes('smirnow')) {
                resultPayload = {
                    match_found: true,
                    sanctions_hit: { match_found: true, score: 0.88, source_list: 'OFAC SDN Blocklist', matched_entry: { name: 'Wladimir Smirnow' } },
                    pep_hit: { match_found: false }
                };
            } else if (normName.includes('petrov') || normName.includes('minister')) {
                resultPayload = {
                    match_found: true,
                    sanctions_hit: { match_found: false },
                    pep_hit: { match_found: true, score: 0.92, pep_tier: 'TIER_2_GOVERNMENT_MINISTER', position: 'Minister of Energy', country: 'RU', source_list: 'Global PEP Register', matched_entry: { name: 'Ivan Petrov' } }
                };
            }

            renderSandboxVerdict(resultPayload, thresholdVal);
        }, 400);
        return;
    }

    try {
        const response = await fetch(`${BASE_URL}/api/v1/screening/search`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                ...getAuthHeaders()
            },
            body: JSON.stringify({ name: name, threshold: thresholdVal })
        });

        if (response.status === 401) {
            await logout();
            return;
        }

        if (!response.ok) throw new Error(`Screening request failed with HTTP ${response.status}`);
        const result = await response.json();
        renderSandboxVerdict(result, thresholdVal);

    } catch (e) {
        log(`API screening error: ${e.message}`, 'error');
        await window.SentinelDialog.alert(`Screening request failed: ${e.message}`, { title: 'Screening Error' });
    }
}

function renderSandboxVerdict(res, threshold) {
    document.getElementById('sandbox-unselected').style.display = 'none';
    document.getElementById('sandbox-verdict-body').style.display = 'block';

    const tbody = document.getElementById('sandbox-hits-tbody');
    tbody.innerHTML = '';

    const sanctionsHit = res.sanctions_hit?.match_found ? res.sanctions_hit : null;
    const pepHit = res.pep_hit?.match_found ? res.pep_hit : null;

    const badge = document.getElementById('sandbox-verdict-badge');
    const verdictTitle = document.getElementById('sandbox-verdict-verdict');

    if (sanctionsHit) {
        badge.innerText = 'SANCTIONS BLOCKLIST HIT';
        badge.className = 'badge badge-red';
        verdictTitle.innerText = 'MANDATORY BLOCKLIST HIT IDENTIFIED (FREEZE FUNDS)';
        verdictTitle.style.color = 'var(--risk-high)';

        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><strong style="color: var(--risk-high); display: inline-flex; align-items: center;"><i data-lucide="ban" style="width:14px;height:14px;stroke-width:2.2;margin-right:5px;"></i> ${_esc(sanctionsHit.matched_entry?.name || '')}</strong></td>
            <td><span class="badge badge-red">${_esc(sanctionsHit.source_list || 'OFAC SDN List')}</span></td>
            <td><strong style="color: var(--risk-high);">${Math.round(Number(sanctionsHit.score || 0) * 100)}%</strong></td>
        `;
        tbody.appendChild(tr);
        log(`SANCTIONS BLOCKLIST HIT: ${sanctionsHit.matched_entry?.name || ''} matched ${sanctionsHit.source_list || ''}`, 'err');

    } else if (pepHit) {
        badge.innerText = 'PEP TIER MATCH (EDD REQUIRED)';
        badge.className = 'badge badge-orange';
        verdictTitle.innerText = `PEP TIER MATCH IDENTIFIED (${String(pepHit.pep_tier || '').replaceAll('_', ' ')})`;
        verdictTitle.style.color = 'var(--risk-med)';

        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><strong style="display: inline-flex; align-items: center;"><i data-lucide="crown" style="width:14px;height:14px;stroke:var(--high);stroke-width:2;margin-right:5px;"></i> ${_esc(pepHit.matched_entry?.name || '')}</strong><br><small style="color: var(--ink-soft);">${_esc(pepHit.position || '')} (${_esc(pepHit.country || '')})</small></td>
            <td><span class="badge badge-orange">${_esc(pepHit.pep_tier || '')}</span></td>
            <td><strong style="color: var(--risk-med);">${Math.round(Number(pepHit.score || 0) * 100)}%</strong></td>
        `;
        tbody.appendChild(tr);
        log(`PEP TIER MATCH: ${pepHit.matched_entry.name} (${pepHit.position}) requires Enhanced Due Diligence (EDD).`, 'warn');

    } else {
        badge.innerText = 'CLEARED';
        badge.className = 'badge badge-green';
        verdictTitle.innerText = 'NO MATCHING SANCTIONS OR PEP PROFILES';
        verdictTitle.style.color = 'var(--risk-low)';
        tbody.innerHTML = '<tr><td colspan="3" style="text-align: center; color: var(--ink-soft);">No sanctioned profiles or PEP tier entities met the similarity threshold.</td></tr>';
        log('Identity screening cleared: No blocklist or PEP tier matches.', 'info');
    }
    if (window.lucide) lucide.createIcons();
}

// ── TAB 4: Regulatory STR Batch Filings ───────────────────────────────────────
async function loadSTRBatches() {
    log('Fetching regulatory STR batch containers list...', 'info');
    if (mockMode) {
        renderMockSTRBatches();
        return;
    }
    try {
        const response = await fetch(`${BASE_URL}/api/v1/str/batch/list`, {
            headers: getAuthHeaders()
        });
        if (!response.ok) throw new Error(`STR batches fetch failed with HTTP ${response.status}`);
        const data = await response.json();
        renderSTRBatches(data.batches || []);
    } catch (e) {
        log(`Could not fetch STR batches from API gateway (${e.message}). Falling back to mock dataset.`, 'warn');
        renderMockSTRBatches();
    }
}

function getStrBatchStatusBadge(status) {
    if (status === 'ACKNOWLEDGED') return 'badge-green';
    if (status === 'GENERATED') return 'badge-blue';
    return 'badge-orange';
}

function renderSTRBatches(batches) {
    const tbody = document.getElementById('str-batch-tbody');
    const empty = document.getElementById('str-batch-empty');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (!batches || batches.length === 0) {
        empty.style.display = 'flex';
        return;
    }
    empty.style.display = 'none';

    batches.forEach(b => {
        const tr = document.createElement('tr');
        const statusBadge = getStrBatchStatusBadge(b.status);
        const shortChecksum = b.checksum ? b.checksum.substring(0, 10) + '...' : '-';

        const safeBatchId = _esc(b.batch_id || '');
        const encBatchId = encodeURIComponent(String(b.batch_id || ''));
        tr.innerHTML = `
            <td><code>${safeBatchId}</code></td>
            <td><strong>${Number(b.record_count || 0)} Records</strong></td>
            <td><strong>$${Number(b.total_amount || 0).toLocaleString(undefined, { minimumFractionDigits: 2 })}</strong></td>
            <td><code>${_esc(shortChecksum)}</code></td>
            <td><span class="badge ${statusBadge}">${_esc(b.status || '')}</span></td>
            <td>${_esc(new Date(b.created_at).toLocaleString())}</td>
            <td>
                <div style="display: flex; gap: 0.35rem;">
                    <a href="${BASE_URL}/api/v1/str/batch/${encBatchId}/download" target="_blank" rel="noopener noreferrer" class="btn btn-outline" style="padding: 0.2rem 0.5rem; font-size: 0.75rem;"><i data-lucide="download" class="btn-icon"></i> XML</a>
                    <button type="button" data-batch-id="${safeBatchId}" class="btn btn-primary str-transmit-btn" style="padding: 0.2rem 0.5rem; font-size: 0.75rem;"><i data-lucide="send" class="btn-icon"></i> Transmit</button>
                </div>
            </td>
        `;
        const txBtn = tr.querySelector('.str-transmit-btn');
        if (txBtn) {
            txBtn.addEventListener('click', () => transmitSTRBatchPackage(txBtn.dataset.batchId || ''));
        }
        tbody.appendChild(tr);
    });
    if (window.lucide) lucide.createIcons({ root: tbody });
}

async function generateSTRBatchPackage() {
    log('Compiling un-batched CLOSED_SAR reports into sealed STR batch container...', 'info');
    if (mockMode) {
        log('Mock STR batch package successfully sealed.', 'success');
        renderMockSTRBatches();
        return;
    }
    try {
        const response = await fetch(`${BASE_URL}/api/v1/str/batch/generate`, {
            method: 'POST',
            headers: getAuthHeaders()
        });
        if (!response.ok) throw new Error(`STR batch generation failed with HTTP ${response.status}`);
        const res = await response.json();
        if (res.batch_id) {
            log(`Sealed regulatory STR batch container: ${res.batch_id} (${res.record_count} cases, total $${res.total_amount.toLocaleString()})`, 'success');
            void loadSTRBatches();
        } else {
            log(res.message || 'No pending un-batched STR reports found.', 'info');
        }
    } catch (e) {
        log(`Failed to generate STR batch container: ${e.message}`, 'warn');
    }
}

async function transmitSTRBatchPackage(batchId) {
    log(`Transmitting full STR batch package ${batchId} to FinCEN/FIU gateway...`, 'info');
    if (mockMode) {
        log(`Mock STR batch ${batchId} transmitted successfully.`, 'success');
        return;
    }
    try {
        const response = await fetch(`${BASE_URL}/api/v1/str/batch/${batchId}/transmit`, {
            method: 'POST',
            headers: getAuthHeaders()
        });
        if (!response.ok) throw new Error(`STR batch transmission failed with HTTP ${response.status}`);
        const res = await response.json();
        log(`STR Batch Transmission Succeeded: Tracking ID=${res.fincen_tracking_id}, Status=${res.status}`, 'success');
        void loadSTRBatches();
    } catch (e) {
        log(`Failed to transmit STR batch package: ${e.message}`, 'warn');
    }
}

function renderMockSTRBatches() {
    renderSTRBatches([
        {
            batch_id: "STR-BATCH-20260716-A1F9C8E4",
            record_count: 14,
            total_amount: 142500.00,
            checksum: "a3f5b7c89911223344556677889900aabbccdd",
            status: "ACKNOWLEDGED",
            created_at: new Date().toISOString()
        }
    ]);
}

async function syncGlobalWatchlists() {
    log('Triggering live watchlist synchronization across OFAC, World-Check, and Dow Jones data sources...', 'info');
    if (mockMode) {
        log('Mock global watchlist sync completed successfully.', 'success');
        return;
    }
    try {
        const response = await fetch(`${BASE_URL}/api/v1/watchlist/sync`, {
            method: 'POST',
            headers: getAuthHeaders()
        });
        if (!response.ok) throw new Error(`Watchlist sync failed with HTTP ${response.status}`);
        const res = await response.json();
        log(`Watchlist Synchronization Complete: Processed ${res.total_records_processed} total entries across OFAC, World-Check & Dow Jones.`, 'success');
    } catch (e) {
        log(`Watchlist synchronization failed: ${e.message}. Please check provider API keys.`, 'warn');
    }
}

