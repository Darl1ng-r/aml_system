/**
 * Sentinel Accessible Modal Dialog & Actionable Toast System (WCAG 2.1 AA + Dark Mode + RTL)
 * ===========================================================================================
 * Replaces native blocking browser alert(), confirm(), and prompt() dialogs with
 * WCAG 2.1 AA compliant <dialog> modals using native .showModal(), automatic focus
 * trapping, focus restoration to the opener element, Escape cancellation, theme-aware
 * tokens, logical RTL positioning, and actionable aria-live toasts (with Retry & Dismiss).
 */
(function () {
    'use strict';

    if (window.SentinelDialog) return;

    function tr(key, fallback) {
        if (window.SentinelI18n && typeof window.SentinelI18n.t === 'function') {
            const val = window.SentinelI18n.t(key);
            if (val && val !== key) return val;
        }
        return fallback;
    }

    function ensureStyles() {
        if (document.getElementById('sentinel-dialog-styles')) return;
        const style = document.createElement('style');
        style.id = 'sentinel-dialog-styles';
        style.textContent = `
            dialog.sentinel-dialog {
                border: 1px solid var(--panel-edge-strong, #DFDDD8);
                border-radius: 14px;
                padding: 0;
                max-width: 440px;
                width: calc(100vw - 32px);
                background: var(--panel, #FFFFFF);
                color: var(--ink, #141517);
                font-family: var(--font-ui, 'Inter', -apple-system, BlinkMacSystemFont, sans-serif);
                box-shadow: var(--shadow-float, 0 24px 60px rgba(20, 21, 23, 0.25));
                overflow: hidden;
                margin: auto;
            }
            dialog.sentinel-dialog::backdrop {
                background: rgba(10, 12, 16, 0.56);
                backdrop-filter: blur(4px);
            }
            .sentinel-dialog-head {
                padding: 18px 22px 12px;
                border-bottom: 1px solid var(--panel-edge, #EFEFED);
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 12px;
            }
            .sentinel-dialog-title {
                margin: 0;
                font-family: var(--font-display, 'Manrope', 'Inter', sans-serif);
                font-size: 16px;
                font-weight: 700;
                color: var(--ink, #141517);
                letter-spacing: -0.01em;
            }
            .sentinel-dialog-body {
                padding: 16px 22px 20px;
                font-size: 13.5px;
                line-height: 1.55;
                color: var(--ink-soft, #3D414A);
            }
            .sentinel-dialog-input {
                margin-top: 12px;
                width: 100%;
                box-sizing: border-box;
                padding: 10px 12px;
                border: 1px solid var(--panel-edge-strong, #D4D2CC);
                border-radius: 8px;
                font-family: inherit;
                font-size: 13.5px;
                color: var(--ink, #141517);
                background: var(--canvas-subtle, #FAF9F7);
            }
            .sentinel-dialog-input:focus-visible {
                outline: 2px solid var(--accent, #F5A623);
                outline-offset: 1px;
                background: var(--panel, #FFFFFF);
            }
            .sentinel-dialog-foot {
                padding: 12px 22px 18px;
                display: flex;
                justify-content: flex-end;
                gap: 10px;
                background: var(--canvas-subtle, #FAF9F7);
                border-top: 1px solid var(--panel-edge, #EFEFED);
            }
            .sentinel-btn {
                padding: 8px 16px;
                border-radius: 8px;
                font-family: inherit;
                font-size: 13px;
                font-weight: 600;
                cursor: pointer;
                border: 1px solid transparent;
                transition: background 120ms ease, opacity 120ms ease;
            }
            .sentinel-btn:focus-visible {
                outline: 2px solid var(--accent, #F5A623);
                outline-offset: 2px;
            }
            .sentinel-btn-secondary {
                background: var(--panel, #FFFFFF);
                color: var(--ink, #141517);
                border-color: var(--panel-edge-strong, #D4D2CC);
            }
            .sentinel-btn-secondary:hover { background: var(--active-bg, #EFEFED); }
            .sentinel-btn-primary {
                background: var(--active, #141517);
                color: var(--panel, #FFFFFF);
            }
            html[data-theme="dark"] .sentinel-btn-primary {
                background: #F5A623;
                color: #111317;
            }
            .sentinel-btn-primary:hover { opacity: 0.9; }
            .sentinel-btn-danger {
                background: #B91C1C;
                color: #FFFFFF;
            }
            .sentinel-btn-danger:hover { background: #991B1B; }
            .sentinel-toast-region {
                position: fixed;
                bottom: 20px;
                inset-inline-end: 20px;
                z-index: 9999;
                display: flex;
                flex-direction: column;
                gap: 8px;
                max-width: min(400px, calc(100vw - 32px));
            }
            .sentinel-toast {
                display: flex;
                align-items: flex-start;
                justify-content: space-between;
                gap: 10px;
                background: #141517;
                color: #F7F7F5;
                padding: 11px 14px;
                border-radius: 10px;
                font-size: 13px;
                line-height: 1.42;
                box-shadow: 0 12px 30px rgba(0, 0, 0, 0.34);
                border: 1px solid rgba(255, 255, 255, 0.12);
                border-inline-start: 3px solid #F5A623;
            }
            .sentinel-toast[data-variant="error"] { border-inline-start-color: #EF4444; }
            .sentinel-toast[data-variant="success"] { border-inline-start-color: #10B981; }
            .sentinel-toast[data-variant="warning"] { border-inline-start-color: #F59E0B; }
            .sentinel-toast-msg { flex: 1 1 auto; min-width: 0; word-break: break-word; }
            .sentinel-toast-actions {
                display: inline-flex;
                align-items: center;
                gap: 6px;
                flex-shrink: 0;
            }
            .sentinel-toast-action-btn {
                border: 1px solid rgba(245, 166, 35, 0.55);
                background: rgba(245, 166, 35, 0.16);
                color: #FDE68A;
                border-radius: 6px;
                padding: 3px 9px;
                font-size: 11.5px;
                font-weight: 600;
                cursor: pointer;
            }
            .sentinel-toast-action-btn:hover { background: rgba(245, 166, 35, 0.28); }
            .sentinel-toast-close {
                border: none;
                background: transparent;
                color: #9CA1AB;
                font-size: 15px;
                line-height: 1;
                padding: 2px 4px;
                cursor: pointer;
                border-radius: 4px;
            }
            .sentinel-toast-close:hover { color: #FFFFFF; background: rgba(255, 255, 255, 0.1); }
        `;
        document.head.appendChild(style);
    }

    function installFocusTrap(dialog) {
        dialog.addEventListener('keydown', (e) => {
            if (e.key !== 'Tab') return;
            const focusables = Array.from(
                dialog.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')
            ).filter((el) => el.offsetParent !== null);
            if (!focusables.length) return;
            const first = focusables[0];
            const last = focusables[focusables.length - 1];
            if (e.shiftKey && document.activeElement === first) {
                e.preventDefault();
                last.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
                e.preventDefault();
                first.focus();
            }
        });
    }

    function createDialogShell(titleText, messageText) {
        ensureStyles();
        const opener = document.activeElement && typeof document.activeElement.focus === 'function'
            ? document.activeElement
            : null;
        const dialog = document.createElement('dialog');
        dialog.className = 'sentinel-dialog';
        dialog.setAttribute('aria-modal', 'true');

        const uid = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
        const titleId = `sentinel-dlg-title-${uid}`;
        const descId = `sentinel-dlg-desc-${uid}`;
        dialog.setAttribute('aria-labelledby', titleId);
        dialog.setAttribute('aria-describedby', descId);

        const head = document.createElement('div');
        head.className = 'sentinel-dialog-head';
        const title = document.createElement('h2');
        title.id = titleId;
        title.className = 'sentinel-dialog-title';
        title.textContent = titleText;
        head.appendChild(title);

        const body = document.createElement('div');
        body.className = 'sentinel-dialog-body';
        const msg = document.createElement('div');
        msg.id = descId;
        msg.textContent = String(messageText || '');
        body.appendChild(msg);

        const foot = document.createElement('div');
        foot.className = 'sentinel-dialog-foot';

        dialog.appendChild(head);
        dialog.appendChild(body);
        dialog.appendChild(foot);
        installFocusTrap(dialog);
        document.body.appendChild(dialog);

        return { dialog, body, foot, opener };
    }

    function showDialog(dialog) {
        if (typeof dialog.showModal === 'function') {
            dialog.showModal();
        } else {
            dialog.setAttribute('open', 'open');
        }
    }

    function closeAndRemove(dialog, opener) {
        try {
            if (dialog.open && typeof dialog.close === 'function') {
                dialog.close();
            }
        } catch (_) { /* ignore */ }
        dialog.remove();
        if (opener && document.contains(opener)) {
            try { opener.focus(); } catch (_) { /* ignore */ }
        }
    }

    window.SentinelDialog = {
        alert(message, opts = {}) {
            return new Promise((resolve) => {
                const { dialog, foot, opener } = createDialogShell(opts.title || 'Compliance Notice', message);
                const okBtn = document.createElement('button');
                okBtn.type = 'button';
                okBtn.className = 'sentinel-btn sentinel-btn-primary';
                okBtn.textContent = opts.confirmText || 'OK';

                const finish = () => {
                    closeAndRemove(dialog, opener);
                    resolve();
                };
                okBtn.addEventListener('click', finish);
                dialog.addEventListener('cancel', (e) => {
                    e.preventDefault();
                    finish();
                });

                foot.appendChild(okBtn);
                showDialog(dialog);
                okBtn.focus();
            });
        },

        confirm(message, opts = {}) {
            return new Promise((resolve) => {
                const { dialog, foot, opener } = createDialogShell(opts.title || 'Confirm Action', message);

                const cancelBtn = document.createElement('button');
                cancelBtn.type = 'button';
                cancelBtn.className = 'sentinel-btn sentinel-btn-secondary';
                cancelBtn.textContent = opts.cancelText || 'Cancel';

                const okBtn = document.createElement('button');
                okBtn.type = 'button';
                okBtn.className = opts.danger ? 'sentinel-btn sentinel-btn-danger' : 'sentinel-btn sentinel-btn-primary';
                okBtn.textContent = opts.confirmText || 'Confirm';

                const finish = (val) => {
                    closeAndRemove(dialog, opener);
                    resolve(val);
                };

                cancelBtn.addEventListener('click', () => finish(false));
                okBtn.addEventListener('click', () => finish(true));
                dialog.addEventListener('cancel', (e) => {
                    e.preventDefault();
                    finish(false);
                });

                foot.appendChild(cancelBtn);
                foot.appendChild(okBtn);
                showDialog(dialog);
                okBtn.focus();
            });
        },

        prompt(message, defaultValue = '', opts = {}) {
            return new Promise((resolve) => {
                const { dialog, body, foot, opener } = createDialogShell(opts.title || 'Audit Rationale Required', message);

                const input = document.createElement('input');
                input.type = 'text';
                input.className = 'sentinel-dialog-input';
                input.value = defaultValue == null ? '' : String(defaultValue);
                input.setAttribute('aria-label', String(message || 'Input'));
                body.appendChild(input);

                const cancelBtn = document.createElement('button');
                cancelBtn.type = 'button';
                cancelBtn.className = 'sentinel-btn sentinel-btn-secondary';
                cancelBtn.textContent = opts.cancelText || 'Cancel';

                const okBtn = document.createElement('button');
                okBtn.type = 'button';
                okBtn.className = 'sentinel-btn sentinel-btn-primary';
                okBtn.textContent = opts.confirmText || 'Submit';

                const finish = (val) => {
                    closeAndRemove(dialog, opener);
                    resolve(val);
                };

                cancelBtn.addEventListener('click', () => finish(null));
                okBtn.addEventListener('click', () => finish(input.value));
                input.addEventListener('keydown', (e) => {
                    if (e.key === 'Enter') {
                        e.preventDefault();
                        finish(input.value);
                    }
                });
                dialog.addEventListener('cancel', (e) => {
                    e.preventDefault();
                    finish(null);
                });

                foot.appendChild(cancelBtn);
                foot.appendChild(okBtn);
                showDialog(dialog);
                input.focus();
                input.select();
            });
        },

        toast(message, variantOrOpts = 'info', durationMs = 4500) {
            ensureStyles();
            const opts = (variantOrOpts && typeof variantOrOpts === 'object')
                ? variantOrOpts
                : { variant: String(variantOrOpts || 'info'), durationMs };
            const variant = opts.variant || 'info';
            const ttl = Number(opts.durationMs !== undefined ? opts.durationMs : durationMs);
            const isAssertive = variant === 'error';

            const regionId = isAssertive ? 'sentinel-toast-region-alert' : 'sentinel-toast-region';
            let region = document.getElementById(regionId);
            if (!region) {
                region = document.createElement('div');
                region.id = regionId;
                region.className = 'sentinel-toast-region';
                region.setAttribute('role', isAssertive ? 'alert' : 'status');
                region.setAttribute('aria-live', isAssertive ? 'assertive' : 'polite');
                region.setAttribute('aria-atomic', 'false');
                if (isAssertive) {
                    region.style.bottom = '76px';
                }
                document.body.appendChild(region);
            }

            const item = document.createElement('div');
            item.className = 'sentinel-toast';
            item.setAttribute('data-variant', variant);

            const msgSpan = document.createElement('span');
            msgSpan.className = 'sentinel-toast-msg';
            msgSpan.textContent = String(message || '');
            item.appendChild(msgSpan);

            const actions = document.createElement('span');
            actions.className = 'sentinel-toast-actions';
            let timerId = null;
            const dismiss = () => {
                if (timerId) window.clearTimeout(timerId);
                item.remove();
            };

            if (typeof opts.onAction === 'function') {
                const actBtn = document.createElement('button');
                actBtn.type = 'button';
                actBtn.className = 'sentinel-toast-action-btn';
                actBtn.textContent = opts.actionLabel || tr('err.try_again', 'Retry');
                actBtn.addEventListener('click', () => {
                    dismiss();
                    try { opts.onAction(); } catch (_) { /* ignore */ }
                });
                actions.appendChild(actBtn);
            }

            if (opts.dismissible !== false) {
                const closeBtn = document.createElement('button');
                closeBtn.type = 'button';
                closeBtn.className = 'sentinel-toast-close';
                closeBtn.setAttribute('aria-label', tr('a11y.dismiss', 'Dismiss notification'));
                closeBtn.textContent = '×';
                closeBtn.addEventListener('click', dismiss);
                actions.appendChild(closeBtn);
            }

            item.appendChild(actions);
            region.appendChild(item);

            if (ttl > 0) {
                timerId = window.setTimeout(dismiss, ttl);
            }
            return { dismiss, element: item };
        }
    };
})();
