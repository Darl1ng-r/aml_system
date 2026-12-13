/**
 * Sentinel AML — Landing Page Scripts
 * Packaged as a standalone module to comply with strict Content-Security-Policy (CSP)
 * Optimized for Core Web Vitals (INP / Main-Thread Budget / Zero Offscreen GPU Drain)
 */

(function () {
  'use strict';

  // --- Modal & Mobile Navigation Controllers ---
  function openVideoWalkthroughModal() {
    const modal = document.getElementById('video-walkthrough-modal');
    if (modal) {
      modal.classList.remove('hidden');
      modal.classList.add('flex');
    }
  }

  function closeVideoWalkthroughModal() {
    const modal = document.getElementById('video-walkthrough-modal');
    if (modal) {
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }
  }

  function toggleMobileMenu() {
    const menu = document.getElementById('mobile-menu');
    if (menu) {
      const isHidden = menu.classList.toggle('hidden');
      document.querySelectorAll('[data-action="toggle-mobile-menu"]').forEach((btn) => {
        btn.setAttribute('aria-expanded', String(!isHidden));
      });
    }
  }

  window.openVideoWalkthroughModal = openVideoWalkthroughModal;
  window.closeVideoWalkthroughModal = closeVideoWalkthroughModal;
  window.toggleMobileMenu = toggleMobileMenu;

  // --- NavSav Interactive Hero Dock Controller ---
  function initHeroModuleDock() {
    const modules = {
      triage: {
        title: 'Case Triage',
        meta: 'L1/L2 Queue · SHAP Attribution',
        kpi: '38ms',
        unit: 'P95',
        href: '/triage',
        thumb: '/static/images/aml_bento_investigator.jpg',
        pinLabel: 'Wire Guard',
        pinMetric: '$48.5B+ screened'
      },
      network: {
        title: 'UBO Network Graph',
        meta: 'Multi-Hop Shell & Cycle Detection',
        kpi: '7-Hop',
        unit: 'depth',
        href: '/network',
        thumb: '/static/images/aml_feature_briefing.jpg',
        pinLabel: 'Graph Forensics',
        pinMetric: '1,240 rings mapped'
      },
      sar: {
        title: 'goAML & FinCEN SAR',
        meta: '1-Click XSD-Validated XML Filing',
        kpi: '100%',
        unit: 'XSD pass',
        href: '/sar/queue',
        thumb: '/static/images/aml_bento_terminal.jpg',
        pinLabel: 'Regulatory E-File',
        pinMetric: 'SHA-256 chained'
      }
    };

    const buttons = document.querySelectorAll('[data-dock-module]');
    if (!buttons.length) return;

    const elImg = document.getElementById('ns-dock-active-img');
    const elTitle = document.getElementById('ns-dock-active-title');
    const elMeta = document.getElementById('ns-dock-active-meta');
    const elKpi = document.getElementById('ns-dock-active-kpi');
    const elUnit = document.getElementById('ns-dock-active-unit');
    const elLink = document.getElementById('ns-dock-active-link');
    const elPinLabel = document.getElementById('ns-pin-label');
    const elPinMetric = document.getElementById('ns-pin-metric');

    buttons.forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.getAttribute('data-dock-module');
        const cfg = modules[key];
        if (!cfg) return;

        buttons.forEach((b) => {
          b.classList.remove('is-active');
          b.setAttribute('aria-pressed', 'false');
        });
        btn.classList.add('is-active');
        btn.setAttribute('aria-pressed', 'true');

        if (elImg) elImg.src = cfg.thumb;
        if (elTitle) elTitle.textContent = cfg.title;
        if (elMeta) elMeta.textContent = cfg.meta;
        if (elKpi) elKpi.textContent = cfg.kpi;
        if (elUnit) elUnit.textContent = cfg.unit;
        if (elLink) elLink.setAttribute('href', cfg.href);
        if (elPinLabel) elPinLabel.textContent = cfg.pinLabel;
        if (elPinMetric) elPinMetric.textContent = cfg.pinMetric;
      });
    });
  }

  // --- Setup Event Listeners Unobtrusively (CSP-Compliant) ---
  document.addEventListener('DOMContentLoaded', () => {
    // 1. Initialize Lucide Icons
    if (window.lucide) {
      window.lucide.createIcons();
    }

    // 2. Initialize Interactive Hero Module Dock
    initHeroModuleDock();

    // 3. Bind Modal Open Triggers
    document.querySelectorAll('[data-action="open-video-modal"]').forEach((el) => {
      el.addEventListener('click', (e) => {
        e.preventDefault();
        openVideoWalkthroughModal();
      });
    });

    // 5. Bind Modal Close Triggers
    document.querySelectorAll('[data-action="close-video-modal"]').forEach((el) => {
      el.addEventListener('click', (e) => {
        e.preventDefault();
        closeVideoWalkthroughModal();
      });
    });

    const videoModal = document.getElementById('video-walkthrough-modal');
    if (videoModal) {
      videoModal.addEventListener('click', (e) => {
        if (e.target === videoModal) {
          closeVideoWalkthroughModal();
        }
      });
    }

    // 6. Bind Mobile Menu Trigger & Links
    document.querySelectorAll('[data-action="toggle-mobile-menu"]').forEach((el) => {
      el.addEventListener('click', (e) => {
        e.preventDefault();
        toggleMobileMenu();
      });
    });

    document.querySelectorAll('#mobile-menu a').forEach((link) => {
      link.addEventListener('click', () => {
        const menu = document.getElementById('mobile-menu');
        if (menu && !menu.classList.contains('hidden')) {
          menu.classList.add('hidden');
        }
      });
    });

    // 7. Bind Range Slider for Phonetic KYC / OFAC SDN Fuzzy Sensitivity
    const threshSlider = document.getElementById('demo-thresh-slider');
    const threshLabel = document.getElementById('demo-thresh-label');
    const threshResult = document.getElementById('demo-thresh-result');
    if (threshSlider && threshLabel) {
      const updateDemoMatch = () => {
        const limit = Number.parseInt(threshSlider.value, 10);
        threshLabel.textContent = `${limit}% Match Limit`;
        if (threshResult) {
          const sampleScore = 92;
          if (sampleScore >= limit) {
            threshResult.textContent = `→ OFAC SDN Blocklist Hit (${sampleScore}% ≥ ${limit}%)`;
            threshResult.style.color = '#F87171';
          } else {
            threshResult.textContent = `→ Cleared Below Threshold (${sampleScore}% < ${limit}%)`;
            threshResult.style.color = '#34D399';
          }
        }
      };
      threshSlider.addEventListener('input', updateDemoMatch);
      updateDemoMatch();
    }

    // 9. Global Keyboard Shortcuts
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeVideoWalkthroughModal();
      }
    });
  });

})();
