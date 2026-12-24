/**
 * AstrBot Deadman · 4-Step Interactive Onboarding Wizard View
 *
 * - Step 1 mounts the SINGLE unified `scope-picker.js` (`mode: 'wizard'`,
 *   compact 3-subtab bar) backed by `store.js` — ZERO Rules <-> Wizard desync!
 * - Explicit `仅保存` (persists immediately + toast, stays on Step 1) and
 *   `保存并继续 →` (persists first, blocks advance with toast on error!).
 * - Dirty-state guard on Stepper tab jumps & modal close / Esc!
 * - Step 2: Private Vault repo + PAT (w/ eye toggle) + Cloud interval + 1-click bootstrap
 * - Step 3: Live SSE dry-run + 4-stage pipeline + 7-gate audit summary
 * - Step 4: 5m popup drill + test notify + finish
 * Pure DOM APIs (no raw HTML injection).
 */

import * as api from '../api.js';
import * as store from '../store.js';
import { t, getLang } from '../i18n.js';
import { createIcon } from '../icons.js';
import { createSegmented } from '../ui/segmented.js';
import { openModal, closeModal } from '../ui/modal.js';
import { showToast } from '../ui/toast.js';
import { mountScopePicker } from '../components/scope-picker.js';
import {
  clearEl,
  clamp,
  formatPopupShort,
  setTag,
  wirePasswordToggle,
  refreshPasswordToggles,
} from '../format.js';

const $ = (id) => document.getElementById(id);

const CLOUD_INTERVAL_MINUTES = { 1: 720, 3: 240, 6: 120, 12: 60 };

const _ctx = {
  step: 1,
  intervalHours: 3,
  dryrunStatus: null, // null | 'running' | 'pass' | 'fail'
  scopePicker: null,
  intervalSeg: null,
  onRefresh: null,
  onTriggerDryrun: null,
  onPreviewPopup: null,
  onTestNotify: null,
  onJumpToCrypto: null,
  onModalToggle: null,
  confirmDialog: null,
};

function mountIntervalSegmented() {
  const mount = $('wiz-interval-mount');
  if (!mount) return;
  if (_ctx.intervalSeg) {
    _ctx.intervalSeg.destroy();
    _ctx.intervalSeg = null;
  }
  clearEl(mount);
  _ctx.intervalSeg = createSegmented({
    value: String(_ctx.intervalHours),
    ariaLabel: t('rules.cloud_interval'),
    size: 'sm',
    options: [1, 3, 6, 12].map((h) => ({
      value: String(h),
      label: `${h}h · ${CLOUD_INTERVAL_MINUTES[h]}m/mo`,
    })),
    onChange(val) {
      _ctx.intervalHours = Number(val) || 3;
      syncWizardIntervalReadout();
    },
  });
  mount.appendChild(_ctx.intervalSeg.element);
  syncWizardIntervalReadout();
}

function syncWizardIntervalReadout() {
  const mins = CLOUD_INTERVAL_MINUTES[_ctx.intervalHours] || 240;
  const readout = $('wiz-minutes-readout');
  if (readout) {
    readout.textContent = `${t('common.minutes_per_month', { mins })} ${t('common.free_quota_note')}`;
  }
}

export function renderWizDryrunBadge() {
  const badge = $('wiz-dryrun-badge');
  if (!badge) return;
  if (_ctx.dryrunStatus === 'running') {
    setTag(badge, t('log.running'), 'tag-warn');
  } else if (_ctx.dryrunStatus === 'pass') {
    setTag(badge, t('archive.audit_pass'), 'tag-ok');
  } else if (_ctx.dryrunStatus === 'fail') {
    setTag(badge, t('archive.audit_fail'), 'tag-danger');
  } else {
    setTag(badge, '--', 'tag-neutral');
  }
}

export function renderWizardAuditSummary() {
  const box = $('wiz-audit-summary');
  if (!box) return;
  const audit = store.getState().audit;
  if (!audit || !audit.available) {
    box.classList.add('is-hidden');
    return;
  }
  clearEl(box);
  box.classList.remove('is-hidden');
  const gates = Array.isArray(audit.gates) ? audit.gates : [];
  const passed = gates.filter((g) => g.passed).length;

  const left = document.createElement('span');
  left.textContent = audit.passed ? t('audit.pass_title') : t('audit.fail_title');
  const right = document.createElement('span');
  right.className = `tag mono ${audit.passed ? 'tag-ok' : 'tag-danger'}`;
  right.textContent = `${passed}/${gates.length || 7} · ${audit.total_hits || 0} ${t('common.hits_unit')}`;
  box.appendChild(left);
  box.appendChild(right);
}

function updateFooterForStep() {
  const step = _ctx.step;
  const prevBtn = $('wiz-btn-prev');
  const saveOnlyBtn = $('wiz-btn-save-only');
  const nextBtn = $('wiz-btn-next');
  const finishBtn = $('wiz-btn-finish');

  if (prevBtn) prevBtn.classList.toggle('is-hidden', step <= 1);
  if (saveOnlyBtn) saveOnlyBtn.classList.toggle('is-hidden', step !== 1);
  if (nextBtn) {
    nextBtn.classList.toggle('is-hidden', step >= 4);
    nextBtn.textContent = step === 1 ? t('wizard.btn_save_next') : t('common.next');
  }
  if (finishBtn) finishBtn.classList.toggle('is-hidden', step < 4);
}

function renderWizardSummaryCard() {
  const card = $('wiz-summary-card');
  if (!card) return;
  clearEl(card);

  const st = store.getState();
  const d = st.draft;
  const b = st.bootstrap || {};
  const audit = st.audit || b.audit || {};
  const status = st.status || b.status || {};
  const repoSlug = ($('wiz-repo-slug')?.value || '').trim() || d.github.repo || st.repo?.slug || '';

  // Header
  const head = document.createElement('div');
  head.className = 'wiz-summary-head';

  const titleWrap = document.createElement('div');
  titleWrap.className = 'wiz-summary-title-row';
  titleWrap.appendChild(createIcon('check-circle', { size: 15 }));
  const titleSpan = document.createElement('span');
  titleSpan.textContent = t('wizard.s4_summary_title');
  titleWrap.appendChild(titleSpan);

  const modeBadge = document.createElement('span');
  modeBadge.className = `tag mono ${status.armed ? 'tag-danger' : 'tag-ok'}`;
  modeBadge.textContent = status.armed ? t('top.mode_armed') : t('wizard.s4_summary_badge');

  head.appendChild(titleWrap);
  head.appendChild(modeBadge);
  card.appendChild(head);

  // 2x2 Live Configuration Recap Grid
  const grid = document.createElement('div');
  grid.className = 'wiz-summary-grid';

  const addItem = (labelKey, valueText, ledCls = 'led-ok', isWarn = false) => {
    const item = document.createElement('div');
    item.className = `wiz-summary-item${isWarn ? ' is-warn' : ''}`;

    const kEl = document.createElement('span');
    kEl.className = 'wiz-summary-k';
    const led = document.createElement('span');
    led.className = `led ${ledCls}`;
    led.setAttribute('aria-hidden', 'true');
    const kTxt = document.createElement('span');
    kTxt.textContent = t(labelKey);
    kEl.appendChild(led);
    kEl.appendChild(kTxt);

    const vEl = document.createElement('span');
    vEl.className = 'wiz-summary-v mono';
    vEl.textContent = valueText;

    item.appendChild(kEl);
    item.appendChild(vEl);
    grid.appendChild(item);
  };

  // 1. Scope
  if (d.archive.adapter === 'folder') {
    const modeLabel = d.archive.folder.pii_mode === 'scrub_and_audit'
      ? t('archive.scope_folder_scrub')
      : t('archive.scope_folder_scan');
    addItem('wizard.s4_sum_scope', t('wizard.s4_scope_folder', { mode: modeLabel }), 'led-ok');
  } else {
    const ab = d.archive.astrbot;
    const wl = Array.isArray(ab.whitelist_groups) ? ab.whitelist_groups.length : 0;
    const priv = t(`private.mode.${ab.private_chat_policy || 'strip_all'}_short`);
    const plugins = (st.discovered.adapter === 'astrbot' && st.discovered.data && Array.isArray(st.discovered.data.plugins))
      ? st.discovered.data.plugins.length
      : Object.keys(ab.plugin_policies || {}).length;
    addItem('wizard.s4_sum_scope', t('wizard.s4_scope_astrbot', { wl, priv, plugins }), 'led-ok');
  }

  // 2. Cloud Vault
  if (repoSlug) {
    addItem('wizard.s4_sum_vault', t('wizard.s4_vault_ok', { repo: repoSlug, h: _ctx.intervalHours }), 'led-ok');
  } else {
    addItem('wizard.s4_sum_vault', t('wizard.s4_vault_unset'), 'led-warn', true);
  }

  // 3. First Pack & Audit
  if (audit.available) {
    const gates = Array.isArray(audit.gates) ? audit.gates : [];
    const passed = gates.filter((g) => g.passed).length;
    const total = gates.length || 7;
    if (audit.passed) {
      addItem('wizard.s4_sum_audit', t('wizard.s4_audit_pass', { passed, total }), 'led-ok');
    } else {
      addItem('wizard.s4_sum_audit', t('wizard.s4_audit_fail', { passed, total, hits: audit.total_hits || 0 }), 'led-danger', true);
    }
  } else {
    addItem('wizard.s4_sum_audit', t('wizard.s4_audit_pending'), 'led-idle');
  }

  // 4. Timing & Encryption
  const warnH = d.timing.warning_hours || 48;
  const trigH = d.timing.trigger_hours || 72;
  const popup = formatPopupShort(d.timing.popup_seconds || 300);
  const enc = d.archive.encryption_enabled ? t('wizard.s4_enc_on') : t('wizard.s4_enc_off');
  addItem('wizard.s4_sum_timing', t('wizard.s4_timing_val', { warn: warnH, trigger: trigH, popup, enc }), 'led-ok');

  card.appendChild(grid);
}

function goToWizardStep(step) {
  const prevStep = _ctx.step;
  const nextStep = clamp(Number(step) || 1, 1, 4);
  const bodyEl = document.querySelector('#modal-wizard .wizard-body');
  if (bodyEl) {
    bodyEl.dataset.dir = nextStep >= prevStep ? 'fwd' : 'back';
  }
  _ctx.step = nextStep;

  const stepper = document.querySelector('#modal-wizard .wizard-stepper');
  if (stepper) {
    stepper.dataset.step = String(_ctx.step);
  }
  const progressFill = $('wiz-progress-fill');
  if (progressFill) {
    progressFill.style.transform = `scaleX(${_ctx.step / 4})`;
  }

  document.querySelectorAll('.wiz-step-tab').forEach((tab) => {
    const s = Number(tab.dataset.step);
    const isAct = s === _ctx.step;
    const isDone = s < _ctx.step;
    tab.classList.toggle('is-active', isAct);
    tab.classList.toggle('is-done', isDone);
    tab.setAttribute('aria-selected', isAct ? 'true' : 'false');

    const badge = tab.querySelector('.wiz-step-badge');
    if (badge) {
      clearEl(badge);
      if (isDone) {
        badge.appendChild(createIcon('check', { size: 11, strokeWidth: 2.5 }));
      } else {
        badge.textContent = String(s);
      }
    }
  });

  [1, 2, 3, 4].forEach((n) => {
    const pane = $(`wiz-pane-${n}`);
    if (pane) pane.classList.toggle('is-hidden', n !== _ctx.step);
  });

  updateFooterForStep();

  if (_ctx.step === 1 && _ctx.scopePicker) {
    requestAnimationFrame(() => {
      if (typeof _ctx.scopePicker.syncIfVisible === 'function') {
        _ctx.scopePicker.syncIfVisible();
      }
    });
  }
  if (_ctx.step === 2 && _ctx.intervalSeg) {
    requestAnimationFrame(() => _ctx.intervalSeg.refresh());
  }
  if (_ctx.step === 3) {
    renderWizardAuditSummary();
  }
  if (_ctx.step === 4) {
    renderWizardSummaryCard();
  }
}

async function persistWizardStep1({ silentSuccess = false } = {}) {
  const saveOnlyBtn = $('wiz-btn-save-only');
  const nextBtn = $('wiz-btn-next');
  if (saveOnlyBtn) saveOnlyBtn.disabled = true;
  if (nextBtn) nextBtn.disabled = true;

  const res = await store.saveConfigPatch({
    sections: ['scope'],
    syncCloud: false,
    language: getLang(),
    refreshBootstrap: true,
  });

  if (saveOnlyBtn) saveOnlyBtn.disabled = false;
  if (nextBtn) nextBtn.disabled = false;

  if (!res.ok) {
    const detail = res.errorKey ? t(res.errorKey) : (res.detail || t('log.failed'));
    showToast(detail, 'danger');
    return false;
  }

  if (!silentSuccess) {
    showToast(t('wizard.saved_step1'), 'ok', 2600);
  }
  return true;
}

async function handleWizardBootstrap() {
  const repo = ($('wiz-repo-slug')?.value || '').trim();
  const token = ($('wiz-pat-input')?.value || '').trim();
  const message = ($('wiz-message-input')?.value || '').trim();

  if (!repo || !repo.includes('/')) {
    showToast(t('err.empty_repo'), 'warn');
    return;
  }

  const btn = $('wiz-btn-bootstrap');
  const statusEl = $('wiz-bootstrap-status');
  if (btn) btn.disabled = true;
  if (statusEl) statusEl.textContent = t('common.loading');

  const res = await api.bootstrapRepo({
    repo,
    token,
    message,
    interval_hours: _ctx.intervalHours,
    lang: getLang(),
    sync_secrets: true,
  });

  if (btn) btn.disabled = false;
  if ($('wiz-pat-input')) $('wiz-pat-input').value = '';

  if (res.ok) {
    if (statusEl) statusEl.textContent = t('toast.bootstrap_ok');
    showToast(t('toast.bootstrap_ok'), 'ok');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(true, true);
  } else {
    const detail = (res.data && res.data.detail) || t('log.failed');
    if (statusEl) statusEl.textContent = detail;
    showToast(detail, 'danger');
  }
}

export function openWizardModal(startStep = 1) {
  const st = store.getState();
  const d = st.draft;
  const msg = st.message || {};

  _ctx.intervalHours = d.timing.cloud_check_interval_hours || 3;
  mountIntervalSegmented();

  if ($('wiz-repo-slug')) $('wiz-repo-slug').value = d.github.repo || st.repo?.slug || '';
  if ($('wiz-pat-input')) $('wiz-pat-input').value = '';
  if ($('wiz-message-input')) $('wiz-message-input').value = (msg.text || '').trim() || t('wizard.s2_msg_default');
  if ($('wiz-bootstrap-status')) $('wiz-bootstrap-status').textContent = '';

  _ctx.step = clamp(Number(startStep) || 1, 1, 4);
  goToWizardStep(_ctx.step);

  openModal('modal-wizard', {
    dismissable: true,
    closeOnBackdrop: true,
    async beforeClose() {
      if (!store.isSectionDirty('scope')) return true;
      if (!_ctx.confirmDialog) return true;
      const discard = await _ctx.confirmDialog({
        title: t('wizard.unsaved_confirm_title'),
        desc: t('wizard.unsaved_confirm_desc'),
        danger: true,
      });
      if (discard) {
        store.resetDraft();
        return true;
      }
      return false;
    },
    onClose() {
      if (typeof _ctx.onModalToggle === 'function') _ctx.onModalToggle(false);
    },
  });
  if (typeof _ctx.onModalToggle === 'function') _ctx.onModalToggle(true);

  if (_ctx.scopePicker) {
    _ctx.scopePicker.setSubtab('groups', { instant: true });
    if (typeof _ctx.scopePicker.syncIfVisible === 'function') {
      _ctx.scopePicker.syncIfVisible();
    } else {
      _ctx.scopePicker.render();
    }
  }

  // Trigger initial discovery if not yet loaded for current adapter
  if (startStep === 1) {
    const adapter = d.archive.adapter;
    const disc = st.discovered;
    const pathVal = adapter === 'folder' ? d.archive.folder.source_dir : d.archive.astrbot.data_dir;
    if (!disc.data || disc.adapter !== adapter) {
      store.runDiscovery(adapter, {
        path: pathVal,
        includePrivate: adapter === 'astrbot' && d.archive.astrbot.private_chat_policy === 'whitelist_only',
      });
    }
  }
}

export function renderWizardLocale() {
  mountIntervalSegmented();
  updateFooterForStep();
  renderWizDryrunBadge();
  renderWizardAuditSummary();
  if (_ctx.step === 4) renderWizardSummaryCard();
  refreshPasswordToggles($('modal-wizard'));
  if (_ctx.scopePicker) _ctx.scopePicker.render({ forceRebuild: true });
}

export function initWizard(callbacks = {}) {
  _ctx.onRefresh = callbacks.onRefresh || null;
  _ctx.onTriggerDryrun = callbacks.onTriggerDryrun || null;
  _ctx.onPreviewPopup = callbacks.onPreviewPopup || null;
  _ctx.onTestNotify = callbacks.onTestNotify || null;
  _ctx.onJumpToCrypto = callbacks.onJumpToCrypto || null;
  _ctx.onModalToggle = callbacks.onModalToggle || null;
  _ctx.confirmDialog = callbacks.confirmDialog || null;

  wirePasswordToggle($('wiz-pat-input'), $('btn-toggle-wiz-pat-eye'));

  // Mount SINGLE unified Scope Picker in compact Wizard mode
  _ctx.scopePicker = mountScopePicker($('wiz-scope-mount'), {
    mode: 'wizard',
    async onJumpToCrypto({ enableEncryption }) {
      if (enableEncryption) {
        store.setDraftPath('archive.encryption_enabled', true);
      }
      // Save Step 1 scope + crypto toggle cleanly before jumping to Crypto card!
      await store.saveConfigPatch({
        sections: enableEncryption ? ['scope', 'crypto'] : ['scope'],
        syncCloud: false,
        language: getLang(),
        refreshBootstrap: false,
      });
      await closeModal('modal-wizard', { force: true });
      if (typeof _ctx.onJumpToCrypto === 'function') {
        _ctx.onJumpToCrypto({ enableEncryption });
      }
    },
  });

  const bind = (id, fn) => {
    const el = $(id);
    if (el) el.addEventListener('click', fn);
  };

  bind('btn-close-wizard', () => closeModal('modal-wizard'));

  // Stepper tab clicks: persist Step 1 cleanly if leaving Step 1 with dirty scope!
  document.querySelectorAll('.wiz-step-tab').forEach((tab) => {
    tab.addEventListener('click', async () => {
      const nextStep = Number(tab.dataset.step);
      if (nextStep === _ctx.step) return;
      if (_ctx.step === 1 && nextStep > 1 && store.isSectionDirty('scope')) {
        const ok = await persistWizardStep1();
        if (!ok) return;
      }
      goToWizardStep(nextStep);
    });
  });

  // Explicit Save-Only button on Step 1
  bind('wiz-btn-save-only', () => persistWizardStep1());

  // Prev / Save & Continue / Finish
  bind('wiz-btn-prev', () => goToWizardStep(_ctx.step - 1));
  bind('wiz-btn-next', async () => {
    if (_ctx.step === 1) {
      const ok = await persistWizardStep1();
      if (!ok) return; // Block advance on failure!
    }
    goToWizardStep(_ctx.step + 1);
  });
  bind('wiz-btn-finish', async () => {
    await closeModal('modal-wizard', { force: true });
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(true, true);
  });

  // Step 2 Bootstrap
  bind('wiz-btn-bootstrap', handleWizardBootstrap);

  // Step 3 Dry-run
  bind('wiz-btn-dryrun', () => {
    if (typeof _ctx.onTriggerDryrun === 'function') {
      _ctx.onTriggerDryrun({
        onStart() {
          _ctx.dryrunStatus = 'running';
          renderWizDryrunBadge();
        },
        onDone(ok) {
          _ctx.dryrunStatus = ok ? 'pass' : 'fail';
          renderWizDryrunBadge();
          renderWizardAuditSummary();
        },
      });
    }
  });

  // Step 4 Rehearsal
  bind('wiz-btn-preview-popup', () => {
    if (typeof _ctx.onPreviewPopup === 'function') _ctx.onPreviewPopup();
  });
  bind('wiz-btn-test-notify', () => {
    if (typeof _ctx.onTestNotify === 'function') _ctx.onTestNotify();
  });
}
