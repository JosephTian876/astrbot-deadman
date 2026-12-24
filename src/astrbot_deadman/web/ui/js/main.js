/**
 * AstrBot Deadman · Modular ES Application Entrypoint
 *
 * Bootstraps:
 * - Theme (Dark Obsidian / Light Braun persisted)
 * - Language (zh / EN full dynamic re-render + i18n.applyDom)
 * - Hardware UI foundations: Tooltip portal, ARIA Modal stack, Lucide SVG icons,
 *   sliding-pill 3-zone topbar navigation (`enhanceSegmented`)
 * - Reactive Sticky Floating Command Save Bar + global Ctrl+S / Cmd+S shortcut
 * - Critical status banners (Workflow disabled 1-click restore, Trigger lock, Demo, Offline)
 * - 30s bootstrap poll + 1s live clock tick + 401 headless auth modal
 * - All modular views (Overview, Rules, Seal, Audit, Wizard, Arch Diagram)
 * Pure DOM APIs (no raw HTML injection).
 */

import * as api from './api.js';
import * as store from './store.js';
import { t, getLang, setLang, applyDom, STORAGE_KEY as LANG_STORAGE_KEY } from './i18n.js';
import { hydrateIcons } from './icons.js';
import { initTooltip, hideTooltip } from './ui/tooltip.js';
import { initModalManager, openModal, closeModal, isModalOpen } from './ui/modal.js';
import { enhanceSegmented } from './ui/segmented.js';
import { showToast } from './ui/toast.js';
import {
  clearEl,
  isFiniteNum,
  formatClock,
  formatLocalDateTime,
  deriveMonogram,
  setModeBadge,
  wirePasswordToggle,
  refreshPasswordToggles,
} from './format.js';

import {
  initOverview,
  renderOverview,
  tickOverviewClock,
  recordLocalOsActivity,
  triggerBackupSync,
  attachJobStream,
  getCurrentJobId,
  setCoverOpen,
  setStatusLine,
  handlePauseResume,
  handlePreviewPopup,
  handleTestNotify,
} from './views/overview.js';
import {
  initRules,
  renderRules,
  jumpToCrypto,
  jumpToSection,
  handleSaveRulesConfig,
} from './views/rules.js';
import {
  initSeal,
  renderSealView,
  jumpToPatCard,
  openArmModal,
  requestDisarm,
  openUnlockModal,
} from './views/seal.js';
import { initAudit, renderAuditView } from './views/audit.js';
import { initWizard, openWizardModal, renderWizardLocale } from './views/wizard.js';
import { initArchModal, openArchModal, renderArchModal } from './views/arch-modal.js';

const $ = (id) => document.getElementById(id);

const THEME_STORAGE_KEY = 'deadman_ui_theme';
const POLL_INTERVAL_MS = 10000;
const TICK_INTERVAL_MS = 1000;
const LOCAL_ACTIVITY_THROTTLE_MS = 1000;

const _app = {
  theme: 'dark',
  themeSwitchRaf: null,
  isRefreshing: false,
  initialLangAdopted: false,
  onboardingAutoOpened: false,
  topnavEnhancer: null,
  confirmResolve: null,
  confirmTriState: false,
};

/* ==========================================================================
   Promise-Based Stackable Confirmation Modal
   ========================================================================== */

function settleConfirm(action) {
  const resolve = _app.confirmResolve;
  const isTriState = _app.confirmTriState;
  _app.confirmResolve = null;
  _app.confirmTriState = false;
  if (typeof resolve !== 'function') return;
  if (isTriState) {
    resolve(action === 'confirm' || action === 'alt' ? action : 'cancel');
  } else {
    resolve(action === 'confirm');
  }
}

function confirmDialog({
  title,
  desc,
  body,
  danger = false,
  confirmText,
  confirmTone,
  cancelText,
  altText,
  altTone = 'warn',
} = {}) {
  return new Promise((resolve) => {
    const hasAlt = Boolean(altText && String(altText).trim());
    _app.confirmResolve = resolve;
    _app.confirmTriState = hasAlt;

    const titleEl = $('modal-confirm-title');
    const descEl = $('modal-confirm-desc');
    const okBtn = $('btn-confirm-ok');
    const cancelBtn = $('btn-confirm-cancel');
    const altBtn = $('btn-confirm-alt');

    if (titleEl) titleEl.textContent = title || t('common.confirm');
    if (descEl) {
      descEl.textContent = (desc !== undefined && desc !== null && desc !== '')
        ? String(desc)
        : String(body || '');
    }

    if (okBtn) {
      const okToneClass = confirmTone === 'danger' || danger
        ? 'hw-btn-danger'
        : confirmTone === 'warn'
          ? 'hw-btn-warn-outline'
          : 'hw-btn-primary';
      okBtn.className = `hw-btn ${okToneClass} hw-btn-sm`;
      okBtn.textContent = confirmText || t('common.confirm');
    }

    if (cancelBtn) {
      cancelBtn.textContent = cancelText || t('common.cancel');
    }

    if (altBtn) {
      if (hasAlt) {
        const altToneClass = altTone === 'danger'
          ? 'hw-btn-danger-outline'
          : altTone === 'warn'
            ? 'hw-btn-warn-outline'
            : altTone === 'primary'
              ? 'hw-btn-primary'
              : '';
        altBtn.className = `hw-btn ${altToneClass ? `${altToneClass} ` : ''}hw-btn-sm`;
        altBtn.textContent = String(altText);
        altBtn.classList.remove('is-hidden');
        altBtn.hidden = false;
      } else {
        altBtn.textContent = '';
        altBtn.classList.add('is-hidden');
        altBtn.hidden = true;
      }
    }

    openModal('modal-confirm', {
      dismissable: true,
      closeOnBackdrop: true,
      onClose() {
        settleConfirm('cancel');
      },
    });
  });
}

function initConfirmModal() {
  const onCancel = () => {
    settleConfirm('cancel');
    closeModal('modal-confirm', { force: true });
  };
  const onOk = () => {
    settleConfirm('confirm');
    closeModal('modal-confirm', { force: true });
  };
  const onAlt = () => {
    settleConfirm('alt');
    closeModal('modal-confirm', { force: true });
  };
  if ($('btn-close-confirm-modal')) $('btn-close-confirm-modal').addEventListener('click', onCancel);
  if ($('btn-confirm-cancel')) $('btn-confirm-cancel').addEventListener('click', onCancel);
  if ($('btn-confirm-ok')) $('btn-confirm-ok').addEventListener('click', onOk);
  if ($('btn-confirm-alt')) $('btn-confirm-alt').addEventListener('click', onAlt);
}

/* ==========================================================================
   Headless Auth Login Overlay (401 Handler)
   ========================================================================== */

function formatLoginError(res) {
  const errCode = String((res && res.data && res.data.error) || '').trim().toLowerCase();
  const codeToKey = {
    invalid_credentials: 'modal.login_err_invalid',
    invalid_token: 'modal.login_err_invalid',
    unauthorized: 'modal.login_err_invalid',
    rate_limited: 'modal.login_err_rate_limited',
    too_many_requests: 'modal.login_err_rate_limited',
    auth_token_not_configured: 'modal.login_err_not_configured',
  };
  let key = codeToKey[errCode] || '';
  if (!key && res) {
    if (res.status === 429) key = 'modal.login_err_rate_limited';
    else if (res.status === 401) key = 'modal.login_err_invalid';
  }
  if (key) {
    const translated = t(key);
    if (translated && translated !== key) return translated;
  }
  return (res && res.data && res.data.detail) || t('log.failed');
}

function openLoginModal() {
  store.setAuthRequired(true);
  const errEl = $('login-error-msg');
  if (errEl) errEl.classList.add('is-hidden');
  openModal('modal-login', {
    dismissable: false,
    closeOnBackdrop: false,
    initialFocus: 'input-login-token',
  });
}

async function closeLoginModal() {
  const errEl = $('login-error-msg');
  if (errEl) {
    errEl.textContent = '';
    errEl.classList.add('is-hidden');
  }
  if (isModalOpen('modal-login')) {
    await closeModal('modal-login', { force: true });
  }
  const inp = $('input-login-token');
  if (inp) {
    inp.value = '';
    inp.type = 'password';
  }
  refreshPasswordToggles($('modal-login'));
}

async function handleLoginSubmit(ev) {
  ev.preventDefault();
  const inp = $('input-login-token');
  const token = inp ? inp.value.trim() : '';
  if (!token) return;

  const errEl = $('login-error-msg');
  if (errEl) errEl.classList.add('is-hidden');

  const btn = $('btn-login-submit');
  if (btn) btn.disabled = true;
  try {
    const res = await api.login(token);
    if (res.ok) {
      store.setAuthRequired(false);
      await loadBootstrap(true, true);
      if (!store.getState().authRequired) {
        await closeLoginModal();
        showToast(t('toast.login_ok'), 'ok');
      }
    } else if (errEl) {
      errEl.textContent = formatLoginError(res);
      errEl.classList.remove('is-hidden');
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ==========================================================================
   Theme & Language Persistence + Full Dynamic Re-Render
   ========================================================================== */

function applyTheme(theme, persist = true) {
  hideTooltip();
  const normalized = theme === 'light' ? 'light' : 'dark';
  _app.theme = normalized;
  const root = document.documentElement;
  if (root.dataset.theme !== normalized) {
    if (_app.themeSwitchRaf !== null) {
      window.cancelAnimationFrame(_app.themeSwitchRaf);
      _app.themeSwitchRaf = null;
    }
    root.classList.add('is-theme-switching');
    root.dataset.theme = normalized;
    void root.offsetHeight;
    _app.themeSwitchRaf = window.requestAnimationFrame(() => {
      _app.themeSwitchRaf = null;
      root.classList.remove('is-theme-switching');
    });
  } else {
    root.dataset.theme = normalized;
  }
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) {
    metaTheme.setAttribute('content', normalized === 'light' ? '#eceae4' : '#0b0c10');
  }
  const lbl = $('theme-toggle-text');
  if (lbl) {
    lbl.textContent = normalized === 'light' ? t('common.theme_dark') : t('common.theme_light');
  }
  if (persist) {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, normalized);
    } catch (_err) {
      // ignore storage errors
    }
  }
}

function initTheme() {
  let saved = 'dark';
  try {
    const s = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (s === 'light' || s === 'dark') saved = s;
  } catch (_err) {
    saved = 'dark';
  }
  applyTheme(saved, false);
}

async function syncDemoLanguage(lang) {
  const st = store.getState();
  if (!st.online || !st.demoMode) return;
  try {
    const normalized = String(lang || '').toLowerCase().startsWith('en') ? 'en' : 'zh';
    await api.saveConfig({ profile: { language: normalized }, sync_cloud: false });
    await loadBootstrap(false, true);
    if (st.discovered.data && st.discovered.adapter) {
      const p = st.discovered.adapter === 'folder'
        ? st.draft.archive.folder.source_dir
        : st.draft.archive.astrbot.data_dir;
      await store.runDiscovery(st.discovered.adapter, {
        path: p,
        includePrivate: st.discovered.includePrivate,
      });
    }
  } catch (_err) {
    // non-fatal demo sync
  }
}

function applyLanguage(lang, persist = true) {
  hideTooltip();
  setLang(lang, persist);
  const toggleText = $('lang-toggle-text');
  if (toggleText) toggleText.textContent = t('common.lang_toggle');
  applyTheme(_app.theme, false);

  renderTopbar();
  renderBanners();
  renderSaveBar();
  renderOverview();
  renderRules({ rebuildSegmented: true });
  renderSealView();
  renderAuditView();
  renderArchModal();
  renderWizardLocale();
  refreshPasswordToggles(document);

  if (_app.topnavEnhancer) {
    requestAnimationFrame(() => _app.topnavEnhancer.refresh(true));
  }

  const st = store.getState();
  setStatusLine(st.online ? t('common.online') : t('common.offline'));
  if (persist && st.demoMode && st.online) {
    syncDemoLanguage(getLang());
  }
}

/* ==========================================================================
   3-Zone Topbar Navigation, Banners & Sticky Floating Save Bar
   ========================================================================== */

function ensureRulesDiscoveryLoaded() {
  const st = store.getState();
  const adapter = st.draft.archive.adapter;
  if (st.online && !st.discovered.loading && (!st.discovered.data || st.discovered.adapter !== adapter)) {
    const pathVal = adapter === 'folder'
      ? st.draft.archive.folder.source_dir
      : st.draft.archive.astrbot.data_dir;
    store.runDiscovery(adapter, {
      path: pathVal,
      includePrivate: adapter === 'astrbot' && st.draft.archive.astrbot.private_chat_policy === 'whitelist_only',
    });
  }
}

function switchView(viewName) {
  const views = {
    overview: $('view-overview'),
    rules: $('view-rules'),
    seal: $('view-seal'),
    audit: $('view-audit'),
  };
  if (!views[viewName]) return;

  document.querySelectorAll('#primary-topnav .tab-btn[data-view]').forEach((btn) => {
    const active = btn.dataset.view === viewName;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });

  Object.entries(views).forEach(([k, el]) => {
    if (!el) return;
    const active = k === viewName;
    el.hidden = !active;
    el.classList.toggle('is-active', active);
  });

  store.setActiveView(viewName);

  if (_app.topnavEnhancer) {
    _app.topnavEnhancer.refresh(false);
  }
  if (viewName === 'overview') {
    renderOverview();
  } else if (viewName === 'rules') {
    ensureRulesDiscoveryLoaded();
  }
}

function renderPatExpiryPill(patExp) {
  const pill = $('btn-pat-expiry-pill');
  const led = $('pat-pill-led');
  const txt = $('pat-pill-text');
  if (!pill || !led || !txt) return;
  if (!patExp || !patExp.stage || patExp.stage === 'unknown') {
    pill.classList.add('is-hidden');
    return;
  }
  const stage = patExp.stage;
  const days = isFiniteNum(patExp.days_remaining) ? Math.max(0, Math.round(patExp.days_remaining)) : null;

  if (stage === 'ok') {
    if (days === null) {
      pill.classList.add('is-hidden');
      return;
    }
    pill.className = 'pat-pill mono';
    led.className = 'led led-ok';
    txt.textContent = t('top.pat_ok', { days });
    return;
  }

  if (stage === '30d' || stage === '7d') {
    pill.className = 'pat-pill mono is-warn';
    led.className = 'led led-warn led-pulse';
    txt.textContent = days !== null ? t('top.pat_warn', { days }) : t('top.pat_critical');
    return;
  }

  pill.className = 'pat-pill mono is-danger';
  led.className = 'led led-danger led-pulse';
  txt.textContent = stage === 'expired' ? t('top.pat_expired') : t('top.pat_critical');
}

function renderTopbar() {
  const st = store.getState();
  const b = st.bootstrap;
  if (!b) return;

  const profile = b.profile || {};
  const status = b.status || {};
  const repo = b.repo || {};
  const brandName = (profile.brand_name || 'AstrBot Deadman').trim();
  const botName = (profile.bot_name || '').trim();

  document.title = `${brandName} // ${t('meta.title_suffix')}`;
  if ($('brand-monogram')) $('brand-monogram').textContent = deriveMonogram(brandName);
  if ($('brand-title')) {
    $('brand-title').textContent = brandName.toUpperCase();
  }

  const modeBadge = $('top-mode-badge');
  if (status.trigger_locked) {
    setModeBadge(modeBadge, t('top.mode_locked'), 'badge-danger');
  } else if (status.paused) {
    setModeBadge(modeBadge, t('top.mode_paused'), 'badge-warn');
  } else if (status.armed) {
    setModeBadge(modeBadge, t('top.mode_armed'), 'badge-armed');
  } else {
    setModeBadge(modeBadge, t('top.mode_drill'), 'badge-ok');
  }

  if ($('top-demo-badge')) $('top-demo-badge').classList.toggle('is-hidden', !b.demo_mode);
  renderPatExpiryPill(repo.pat_expiry);

  const repoMetaStr = repo.slug ? repo.slug : 'local-only';
  if ($('topbar-repo-meta')) {
    $('topbar-repo-meta').textContent = botName && botName !== brandName
      ? `${botName} · ${repoMetaStr}`
      : repoMetaStr;
  }
  if ($('topbar-platform')) $('topbar-platform').textContent = `${b.platform || 'unknown'} · v${b.version || '1.0'}`;
  if ($('last-sync-clock')) $('last-sync-clock').textContent = formatClock(new Date(st.lastSyncLocalMs || Date.now()));

  if ($('conn-led')) $('conn-led').className = st.online ? 'led led-ok' : 'led led-danger';
  if ($('conn-label')) $('conn-label').textContent = st.online ? t('common.online') : t('common.offline');

  const tasks = Array.isArray(b.tasks) ? b.tasks : [];
  const totalTasks = tasks.length;
  const readyTasks = tasks.filter((item) => {
    const s = String(item.state || item.status || '').toLowerCase();
    return s === 'ready' || s === 'running' || s === 'active';
  }).length;
  const tLed = $('tasks-led');
  const tLbl = $('tasks-label');
  if (tLed && tLbl) {
    if (totalTasks === 0) {
      tLed.className = 'led led-idle';
      tLbl.textContent = t('top.tasks_na');
    } else {
      tLed.className = readyTasks === totalTasks ? 'led led-ok' : 'led led-warn';
      tLbl.textContent = t('top.tasks_label', { ok: readyTasks, total: totalTasks });
    }
  }
}

function showGlobalAlert(title, desc, variant, btnLabel, btnHandler) {
  const el = $('global-alert');
  if (!el) return;
  el.className = `alert-strip ${variant === 'danger' ? 'is-danger' : variant === 'info' ? 'is-info' : ''}`;
  if ($('global-alert-title')) $('global-alert-title').textContent = title || '';
  if ($('global-alert-desc')) $('global-alert-desc').textContent = desc || '';
  const btn = $('global-alert-btn');
  if (btn) {
    if (btnLabel && typeof btnHandler === 'function') {
      btn.textContent = btnLabel;
      btn.classList.remove('is-hidden');
      btn.onclick = btnHandler;
    } else {
      btn.classList.add('is-hidden');
      btn.onclick = null;
    }
  }
}

function hideGlobalAlert() {
  const el = $('global-alert');
  if (el) el.classList.add('is-hidden');
}

function renderBanners() {
  const st = store.getState();
  const b = st.bootstrap;
  if (!b) return;
  const repo = b.repo || {};
  const status = b.status || {};

  // 1. Workflow disabled banner
  const wfDisabled = repo.workflow_state === 'disabled_inactivity' || repo.workflow_state === 'disabled_manually';
  const wfBanner = $('banner-workflow-disabled');
  if (wfBanner) {
    wfBanner.classList.toggle('is-hidden', !wfDisabled);
    const wfDesc = $('banner-workflow-desc');
    if (wfDisabled && wfDesc) {
      wfDesc.textContent = repo.workflow_state === 'disabled_manually'
        ? t('banner.workflow_manual')
        : t('banner.workflow_inactivity');
    }
  }

  // 2. Post-trigger read-only lock banner
  const lockBanner = $('banner-trigger-locked');
  if (lockBanner) lockBanner.classList.toggle('is-hidden', !status.trigger_locked);

  // 3. Global alert priority
  if (!st.online) {
    showGlobalAlert(
      t('banner.offline_title'),
      t('banner.offline_desc'),
      'danger',
      t('banner.offline_btn'),
      () => loadBootstrap(true)
    );
  } else if (repo.reachable && repo.is_private === false) {
    showGlobalAlert(t('banner.public_title'), t('banner.public_desc'), 'danger');
  } else if (status.paused) {
    showGlobalAlert(
      t('banner.paused_title'),
      t('banner.paused_desc'),
      'warn',
      t('banner.paused_btn'),
      () => handlePauseResume(false)
    );
  } else if (status.snoozed && status.snooze_until_utc) {
    showGlobalAlert(
      t('banner.snoozed_title'),
      t('banner.snoozed_desc', { until: formatLocalDateTime(status.snooze_until_utc) }),
      'info'
    );
  } else if (b.demo_mode) {
    showGlobalAlert(t('banner.demo_title'), t('banner.demo_desc'), 'info');
  } else {
    hideGlobalAlert();
  }
}

function renderSaveBar() {
  const st = store.getState();
  const dirtySections = store.getDirtySections();
  const isDirty = dirtySections.length > 0;
  const wizardOpen = isModalOpen('modal-wizard');
  const visible = isDirty && !wizardOpen;

  const navDot = $('nav-rules-dirty');
  if (navDot) navDot.classList.toggle('is-hidden', !isDirty);

  const bar = $('save-bar');
  if (bar) bar.classList.toggle('is-visible', visible);
  document.body.classList.toggle('has-dirty-bar', visible);
  document.documentElement.classList.toggle('has-dirty-bar', visible);

  const titleEl = $('save-bar-title');
  if (titleEl) {
    titleEl.textContent = dirtySections.length > 1
      ? t('savebar.dirty_count', { n: dirtySections.length })
      : t('rules.dirty_notice');
  }

  const tagsHost = $('save-bar-tags');
  if (tagsHost) {
    clearEl(tagsHost);
    dirtySections.forEach((sec) => {
      const tag = document.createElement('button');
      tag.type = 'button';
      tag.className = 'save-bar-tag mono';
      tag.dataset.section = sec;
      tag.textContent = t(`savebar.section.${sec}`);
      tag.addEventListener('click', () => {
        const targetId = `sec-${sec}`;
        if (store.getState().activeView !== 'rules') {
          switchView('rules');
          window.setTimeout(() => jumpToSection(targetId), 80);
        } else {
          jumpToSection(targetId);
        }
      });
      tagsHost.appendChild(tag);
    });
  }

  const btnSave = $('btn-save-config');
  const btnReset = $('btn-reset-config');
  if (btnSave) btnSave.disabled = Boolean(st.saving);
  if (btnReset) btnReset.disabled = Boolean(st.saving);
}

/* ==========================================================================
   Bootstrap Fetch & Offline Handling
   ========================================================================== */

function renderOfflineState(detail) {
  store.setOffline();
  if ($('conn-led')) $('conn-led').className = 'led led-danger';
  if ($('conn-label')) $('conn-label').textContent = t('common.offline');
  setModeBadge($('top-mode-badge'), t('common.offline'), 'badge-danger');
  showGlobalAlert(
    t('banner.offline_title'),
    detail || t('banner.offline_desc'),
    'danger',
    t('banner.offline_btn'),
    () => loadBootstrap(true)
  );
  setStatusLine(t('common.offline'));
}

async function loadBootstrap(forceRefresh = false, quiet = false) {
  if (_app.isRefreshing) return;
  _app.isRefreshing = true;
  const refreshBtn = $('btn-refresh');
  if (refreshBtn && !quiet) refreshBtn.classList.add('is-spinning');

  try {
    const res = await api.fetchBootstrap({ refresh: forceRefresh });
    if (!res.ok) {
      renderOfflineState(res.data && (res.data.detail || res.data.error));
      return;
    }

    const data = res.data;
    if (data.auth_required) {
      openLoginModal();
      return;
    }

    store.hydrateFromBootstrap(data, { forceSyncDraft: false });

    // Adopt server language once if user hasn't stored an explicit preference
    if (!_app.initialLangAdopted) {
      _app.initialLangAdopted = true;
      if (data.profile && data.profile.language) {
        let hasSavedLang = false;
        try {
          hasSavedLang = Boolean(window.localStorage.getItem(LANG_STORAGE_KEY));
        } catch (_err) {
          hasSavedLang = false;
        }
        if (!hasSavedLang) {
          const targetLang = String(data.profile.language).toLowerCase().startsWith('en') ? 'en' : 'zh';
          if (targetLang !== getLang()) {
            applyLanguage(targetLang, false);
          }
        }
      }
      applyTheme(_app.theme, false);
    }

    renderAll();
    await closeLoginModal();

    // If user switched into Rules tab during cold load before bootstrap returned, trigger discovery now
    if (store.getState().activeView === 'rules') {
      ensureRulesDiscoveryLoaded();
    }

    // Attach SSE if an active background job is running
    if (data.active_job && data.active_job.job_id && data.active_job.status === 'running') {
      if (getCurrentJobId() !== data.active_job.job_id) {
        attachJobStream(data.active_job.job_id, 'main');
      }
    }

    // Auto-open onboarding wizard once if needs_onboarding === true
    if (data.needs_onboarding === true && !_app.onboardingAutoOpened) {
      _app.onboardingAutoOpened = true;
      openWizardModal(1);
    }

    setStatusLine(t('common.online'));
  } catch (err) {
    renderOfflineState(err && err.message ? err.message : t('banner.offline_desc'));
  } finally {
    _app.isRefreshing = false;
    if (refreshBtn) refreshBtn.classList.remove('is-spinning');
  }
}

function renderAll() {
  renderTopbar();
  renderBanners();
  renderOverview();
  renderSealView();
  renderAuditView();
}

async function handleEnableWorkflow() {
  const btn = $('btn-enable-workflow');
  if (btn) btn.disabled = true;
  const res = await api.enableWorkflow();
  if (btn) btn.disabled = false;
  if (res.ok) {
    showToast(t('toast.workflow_enabled'), 'ok');
    await loadBootstrap(true, true);
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

/* ==========================================================================
   Global Event Wiring & App Entrypoint
   ========================================================================== */

function bindGlobalEvents() {
  // 3-Zone sliding-pill topbar nav
  _app.topnavEnhancer = enhanceSegmented($('primary-topnav'), {
    itemSelector: '.tab-btn[data-view]',
    activeClass: 'is-active',
    onSelect(btn) {
      if (btn && btn.dataset.view) switchView(btn.dataset.view);
    },
  });

  document.querySelectorAll('#primary-topnav .tab-btn[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  document.querySelectorAll('[data-goto]').forEach((btn) => {
    if (btn.id === 'btn-step1-action') return;
    btn.addEventListener('click', () => switchView(btn.dataset.goto));
  });

  const bind = (id, fn) => {
    const el = $(id);
    if (el) el.addEventListener('click', fn);
  };

  bind('btn-pat-expiry-pill', jumpToPatCard);
  bind('btn-refresh', () => loadBootstrap(true));
  bind('btn-theme-toggle', () => {
    const cur = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
    applyTheme(cur === 'light' ? 'dark' : 'light', true);
  });
  bind('btn-lang-toggle', () => {
    applyLanguage(getLang() === 'en' ? 'zh' : 'en', true);
  });
  bind('btn-open-wizard', () => openWizardModal(1));
  bind('btn-open-arch', openArchModal);
  bind('btn-enable-workflow', handleEnableWorkflow);
  bind('btn-open-unlock-modal', openUnlockModal);

  // Sticky Floating Save Bar actions
  bind('btn-save-config', () => handleSaveRulesConfig());
  bind('btn-reset-config', () => {
    store.resetDraft();
    showToast(t('toast.config_reset'), 'info', 2200);
  });

  // Headless Login form
  const loginForm = $('login-form');
  if (loginForm) loginForm.addEventListener('submit', handleLoginSubmit);
  const loginInp = $('input-login-token');
  if (loginInp) {
    loginInp.addEventListener('input', () => {
      const errEl = $('login-error-msg');
      if (errEl) errEl.classList.add('is-hidden');
    });
  }

  // Global Ctrl+S / Cmd+S Save Shortcut
  document.addEventListener('keydown', (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 's') {
      ev.preventDefault();
      if (isModalOpen('modal-wizard')) {
        const wizSaveBtn = $('wiz-btn-save-only');
        if (wizSaveBtn && !wizSaveBtn.classList.contains('is-hidden') && !wizSaveBtn.disabled) {
          wizSaveBtn.click();
        }
        return;
      }
      if (store.isDirty()) {
        handleSaveRulesConfig();
      } else if (store.getState().activeView === 'seal' && store.getState().messageDirty) {
        const msgBtn = $('btn-save-msg-local');
        if (msgBtn && !msgBtn.disabled) msgBtn.click();
      }
    }
  });

  // Keep Sticky Save Bar synchronized with dirty state & modal open/close
  store.subscribe(() => {
    renderSaveBar();
  }, ['dirty', 'draft', 'bootstrap']);
}

function init() {
  initTheme();
  setLang(getLang(), false);
  applyDom(document);
  hydrateIcons(document);
  initTooltip();
  initModalManager();
  initConfirmModal();

  api.setAuthHandler(openLoginModal);
  wirePasswordToggle($('input-login-token'), $('btn-toggle-login-eye'));

  const langBtnTxt = $('lang-toggle-text');
  if (langBtnTxt) langBtnTxt.textContent = t('common.lang_toggle');
  applyTheme(_app.theme, false);

  initOverview({
    onRefresh: loadBootstrap,
    onOpenArmModal: openArmModal,
    onRequestDisarm: requestDisarm,
    onSwitchView: switchView,
  });

  initRules({
    onRefresh: loadBootstrap,
    confirmDialog,
  });

  initSeal({
    onRefresh: loadBootstrap,
    confirmDialog,
    onSwitchView: switchView,
    onSetCoverOpen: setCoverOpen,
    onTriggerBackup() {
      switchView('overview');
      triggerBackupSync('main');
    },
    onJumpToProxy() {
      switchView('rules');
      window.setTimeout(() => jumpToSection('sec-proxy'), 120);
    },
    onOpenWizard: openWizardModal,
  });

  initAudit({
    onRerunAudit() {
      switchView('overview');
      triggerBackupSync('main');
    },
  });

  initWizard({
    onRefresh: loadBootstrap,
    onTriggerDryrun: (handlers) => triggerBackupSync('wizard', handlers),
    onPreviewPopup: handlePreviewPopup,
    onTestNotify: handleTestNotify,
    onJumpToCrypto({ enableEncryption }) {
      switchView('rules');
      window.setTimeout(() => jumpToCrypto({ enableEncryption }), 120);
    },
    onModalToggle() {
      renderSaveBar();
    },
    confirmDialog,
  });

  initArchModal();
  bindGlobalEvents();

  if ($('status-line')) $('status-line').textContent = t('common.loading');
  loadBootstrap(false);

  // 1s live countdown tick
  window.setInterval(() => {
    if (store.getState().activeView === 'overview' && store.getState().bootstrap) {
      tickOverviewClock();
    }
  }, TICK_INTERVAL_MS);

  // Passive local user activity listener (throttled to 1s) keeps live OS-idle
  // display truthfully anchored at 0s while interacting with the console
  let lastLocalActivityMs = 0;
  const onLocalUserInput = () => {
    const now = Date.now();
    if (now - lastLocalActivityMs < LOCAL_ACTIVITY_THROTTLE_MS) return;
    lastLocalActivityMs = now;
    recordLocalOsActivity();
  };
  window.addEventListener('pointermove', onLocalUserInput, { passive: true });
  window.addEventListener('pointerdown', onLocalUserInput, { passive: true });
  window.addEventListener('keydown', onLocalUserInput, { passive: true });

  // Refresh immediately when returning to a visible tab
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && !store.getState().authRequired) {
      loadBootstrap(false, true);
    }
  });

  // 10s visible-tab background bootstrap sync (0 CPU when minimized/hidden)
  window.setInterval(() => {
    if (!document.hidden && !store.getState().authRequired) {
      loadBootstrap(false, true);
    }
  }, POLL_INTERVAL_MS);
}

init();
