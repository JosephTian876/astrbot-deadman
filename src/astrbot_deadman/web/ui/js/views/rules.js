/**
 * AstrBot Deadman · Rules & Schedule View
 *
 * Desktop sticky section jump rail, Profile, Liveness signals, Timing & Cloud
 * interval, unified `scope-picker.js` (`mode: 'rules'`), AEAD Encryption w/
 * password eye & strength meter, Notifications + custom `.provider-grid`
 * 10-platform Webhook & Trusted Contact manager (ZERO native <select>),
 * GitHub Proxy, and localized OS Scheduled Tasks.
 * Pure DOM APIs (no raw HTML injection).
 */

import * as api from '../api.js';
import { apiTestImTarget } from '../api.js';
import * as store from '../store.js';
import { classifyEndpointReachability } from '../store.js';
import { t, getLang, localizeTaskState, getWebhookMeta, listWebhookProviders } from '../i18n.js';
import { createIcon } from '../icons.js';
import { createSegmented } from '../ui/segmented.js';
import { setDrawerOpen, bindDrawerToggle } from '../ui/drawer.js';
import { setTooltip } from '../ui/tooltip.js';
import { openModal, closeModal } from '../ui/modal.js';
import { showToast } from '../ui/toast.js';
import { mountScopePicker } from '../components/scope-picker.js';
import { initImTargetModal, openImTargetModal } from '../components/im-target-modal.js';
import {
  clearEl,
  isFiniteNum,
  parseCsvList,
  maskUrlDisplay,
  setTag,
  evaluatePassphraseStrength,
  wirePasswordToggle,
  refreshPasswordToggles,
  flashCopyButton,
} from '../format.js';

const $ = (id) => document.getElementById(id);

const CLOUD_INTERVAL_MINUTES = { 1: 720, 3: 240, 6: 120, 12: 60 };

const _ctx = {
  onRefresh: null,
  confirmDialog: null,
  scopePicker: null,
  cloudIntervalSeg: null,
  smtpSecuritySeg: null,
  proxyModeSeg: null,
  activeRailSection: 'profile',
  railScrollLock: null,
  railRafPending: false,
  railResizeObserver: null,
  railUserClickedBottom: false,
  whModalMode: 'webhook', // 'webhook' | 'contact'
  whEditIndex: -1,
  whSelectedProvider: 'telegram',
  whMentionUsers: [],
  autostartBusy: { guardian: false, web: false },
  webHighlightTimer: null,
};

function syncInputIfNotFocused(el, nextValue) {
  if (!el) return;
  if (document.activeElement === el) return;
  const str = String(nextValue ?? '');
  if (el.value !== str) el.value = str;
}

/* ==========================================================================
   Segmented Controls (Cloud Interval, SMTP Security, Proxy Mode)
   ========================================================================== */

function mountCloudIntervalSegmented() {
  const mount = $('cloud-interval-mount');
  if (!mount) return;
  if (_ctx.cloudIntervalSeg) {
    _ctx.cloudIntervalSeg.destroy();
    _ctx.cloudIntervalSeg = null;
  }
  clearEl(mount);
  const hours = store.getState().draft.timing.cloud_check_interval_hours || 3;
  _ctx.cloudIntervalSeg = createSegmented({
    value: String(hours),
    ariaLabel: t('rules.cloud_interval'),
    size: 'sm',
    options: [1, 3, 6, 12].map((h) => ({
      value: String(h),
      label: `${h}h · ${CLOUD_INTERVAL_MINUTES[h]}m/mo`,
    })),
    onChange(val) {
      store.setDraftPath('timing.cloud_check_interval_hours', Number(val) || 3);
    },
  });
  mount.appendChild(_ctx.cloudIntervalSeg.element);
}

function mountSmtpSecuritySegmented() {
  const mount = $('smtp-security-mount');
  if (!mount) return;
  if (_ctx.smtpSecuritySeg) {
    _ctx.smtpSecuritySeg.destroy();
    _ctx.smtpSecuritySeg = null;
  }
  clearEl(mount);
  const sec = store.getState().draft.notifications.email.security || 'ssl';
  _ctx.smtpSecuritySeg = createSegmented({
    value: sec,
    ariaLabel: t('rules.smtp_security'),
    size: 'sm',
    fullWidth: true,
    equalWidth: true,
    options: [
      { value: 'ssl', label: t('rules.smtp_sec_ssl') },
      { value: 'starttls', label: t('rules.smtp_sec_starttls') },
      { value: 'none', label: t('rules.smtp_sec_none') },
    ],
    onChange(val) {
      store.setDraftPath('notifications.email.security', val);
    },
  });
  mount.appendChild(_ctx.smtpSecuritySeg.element);
}

function mountProxyModeSegmented() {
  const mount = $('proxy-mode-mount');
  if (!mount) return;
  if (_ctx.proxyModeSeg) {
    _ctx.proxyModeSeg.destroy();
    _ctx.proxyModeSeg = null;
  }
  clearEl(mount);
  const mode = store.getState().draft.github.proxy_mode || 'system';
  _ctx.proxyModeSeg = createSegmented({
    value: mode,
    ariaLabel: t('rules.proxy_title'),
    size: 'sm',
    options: [
      { value: 'system', label: t('rules.proxy_system') },
      { value: 'custom', label: t('rules.proxy_custom') },
      { value: 'direct', label: t('rules.proxy_direct') },
    ],
    onChange(val) {
      store.setDraftPath('github.proxy_mode', val);
      validateRulesUI();
    },
  });
  mount.appendChild(_ctx.proxyModeSeg.element);
}

/* ==========================================================================
   Deterministic Sliding-Pill Sidebar Jump Rail (Zero Flicker Scroll-Spy)
   ========================================================================== */

function positionRailPill(activeBtn, { instant = false } = {}) {
  const pill = $('rules-rail-pill');
  const listEl = $('rules-rail-list');
  if (!pill || !listEl) return;

  if (window.getComputedStyle(pill).display === 'none') {
    return;
  }

  if (!activeBtn || activeBtn.offsetHeight === 0 || activeBtn.offsetWidth === 0) {
    pill.style.opacity = '0';
    return;
  }

  if (instant) {
    pill.classList.add('is-instant');
  }

  pill.style.transform = `translate3d(0, ${activeBtn.offsetTop}px, 0)`;
  pill.style.height = `${activeBtn.offsetHeight}px`;
  pill.style.opacity = '1';

  if (instant) {
    void pill.offsetHeight;
    requestAnimationFrame(() => {
      pill.classList.remove('is-instant');
    });
  }
}

function setActiveRailSection(section, { instant = false } = {}) {
  const rail = $('rules-rail');
  if (!rail || !section) return;
  _ctx.activeRailSection = section;

  let activeBtn = null;
  rail.querySelectorAll('.rail-link').forEach((btn) => {
    const isAct = btn.dataset.section === section;
    btn.classList.toggle('is-active', isAct);
    if (isAct) {
      btn.setAttribute('aria-current', 'true');
      activeBtn = btn;
    } else {
      btn.removeAttribute('aria-current');
    }
  });

  positionRailPill(activeBtn, { instant });
}

function releaseRailClickLock() {
  const lock = _ctx.railScrollLock;
  if (!lock) return;
  if (lock.settleTimer !== null) window.clearTimeout(lock.settleTimer);
  if (lock.maxTimer !== null) window.clearTimeout(lock.maxTimer);
  if (lock.scrollEndHandler) {
    window.removeEventListener('scrollend', lock.scrollEndHandler);
  }
  _ctx.railScrollLock = null;
}

function refreshRailSettleTimer(lock, delayMs = 220) {
  if (!lock || _ctx.railScrollLock !== lock) return;
  if (lock.settleTimer !== null) window.clearTimeout(lock.settleTimer);
  lock.settleTimer = window.setTimeout(() => {
    if (_ctx.railScrollLock === lock) {
      releaseRailClickLock();
    }
  }, delayMs);
}

function engageRailClickLock(section, maxMs = 2600) {
  releaseRailClickLock();
  const now = Date.now();
  const lock = {
    targetId: section,
    startedAt: now,
    maxUntil: now + maxMs,
    settleTimer: null,
    maxTimer: null,
    scrollEndHandler: null,
  };
  _ctx.railScrollLock = lock;
  _ctx.railUserClickedBottom = true;

  // Fallback settle timer if target is already in place (zero scroll events)
  refreshRailSettleTimer(lock, 260);

  // Hard upper ceiling so lock can never stick indefinitely
  lock.maxTimer = window.setTimeout(() => {
    if (_ctx.railScrollLock === lock) {
      releaseRailClickLock();
    }
  }, maxMs);

  // Arm scrollend on next frame (after scrollIntoView starts) and ignore
  // early cancellation events (<160ms) from an interrupted previous smooth scroll
  requestAnimationFrame(() => {
    if (_ctx.railScrollLock !== lock) return;
    const onScrollEnd = () => {
      if (_ctx.railScrollLock !== lock) return;
      if (Date.now() - lock.startedAt < 160) return;
      releaseRailClickLock();
    };
    lock.scrollEndHandler = onScrollEnd;
    window.addEventListener('scrollend', onScrollEnd);
  });
}

function getVisibleRuleSections() {
  return Array.from(document.querySelectorAll('#view-rules .rules-section')).filter(
    (el) => el.offsetParent !== null
  );
}

function syncRailFromScroll() {
  const rulesView = $('view-rules');
  if (!rulesView || rulesView.hidden || rulesView.offsetParent === null) return;

  if (_ctx.railScrollLock) {
    if (Date.now() < _ctx.railScrollLock.maxUntil) return;
    releaseRailClickLock();
  }

  const sections = getVisibleRuleSections();
  if (!sections.length) return;

  const firstSec = sections[0].getAttribute('data-rule-section');
  const lastSec = sections[sections.length - 1].getAttribute('data-rule-section');
  const docEl = document.documentElement;
  const nearTop = window.scrollY <= 16;
  const nearBottom = (window.scrollY + window.innerHeight) >= (docEl.scrollHeight - 10);

  let chosen = firstSec;

  if (nearTop) {
    _ctx.railUserClickedBottom = false;
    chosen = firstSec;
  } else if (nearBottom) {
    // Keep explicitly clicked section if it is already visible in the bottom viewport
    const curEl = sections.find((el) => el.getAttribute('data-rule-section') === _ctx.activeRailSection);
    const curRect = curEl ? curEl.getBoundingClientRect() : null;
    const curInView = Boolean(curRect && curRect.bottom > 100 && curRect.top < window.innerHeight);
    chosen = (_ctx.railUserClickedBottom && curInView) ? _ctx.activeRailSection : lastSec;
  } else {
    _ctx.railUserClickedBottom = false;
    for (const el of sections) {
      const rect = el.getBoundingClientRect();
      if (rect.top <= 130) {
        chosen = el.getAttribute('data-rule-section') || chosen;
      } else {
        break;
      }
    }
  }

  if (chosen && chosen !== _ctx.activeRailSection) {
    setActiveRailSection(chosen, { instant: false });
  }
}

export function syncRulesRail({ instant = true } = {}) {
  const rulesView = $('view-rules');
  if (!rulesView || rulesView.hidden) return;
  if (!_ctx.railScrollLock) {
    syncRailFromScroll();
  }
  const activeBtn = document.querySelector(`#rules-rail .rail-link[data-section="${_ctx.activeRailSection}"]`)
    || document.querySelector('#rules-rail .rail-link.is-active')
    || document.querySelector('#rules-rail .rail-link');
  if (activeBtn) {
    positionRailPill(activeBtn, { instant });
  }
}

function setupJumpRail() {
  const rail = $('rules-rail');
  const listEl = $('rules-rail-list');
  if (!rail) return;

  const links = Array.from(rail.querySelectorAll('.rail-link'));
  links.forEach((btn) => {
    btn.addEventListener('click', () => {
      const section = btn.dataset.section;
      const targetId = btn.dataset.target;
      const targetEl = targetId ? $(targetId) : null;
      if (!targetEl || !section) return;

      setActiveRailSection(section, { instant: false });
      engageRailClickLock(section);
      targetEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  });

  // Throttled geometric scroll-spy w/ trailing-edge click-lock settle refresh
  const onScroll = () => {
    const lock = _ctx.railScrollLock;
    if (lock) {
      if (Date.now() < lock.maxUntil) {
        refreshRailSettleTimer(lock, 220);
        return;
      }
      releaseRailClickLock();
    }
    if (_ctx.railRafPending) return;
    _ctx.railRafPending = true;
    requestAnimationFrame(() => {
      _ctx.railRafPending = false;
      syncRailFromScroll();
    });
  };
  window.addEventListener('scroll', onScroll, { passive: true });

  // Immediately release click-lock on manual user scroll/navigation input
  const releaseOnManual = () => {
    _ctx.railUserClickedBottom = false;
    releaseRailClickLock();
  };
  window.addEventListener('wheel', releaseOnManual, { passive: true });
  window.addEventListener('touchstart', releaseOnManual, { passive: true });
  window.addEventListener('pointerdown', (ev) => {
    if (ev.target instanceof Element && ev.target.closest('#rules-rail')) return;
    releaseOnManual();
  }, { passive: true });
  window.addEventListener('keydown', (ev) => {
    if (['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', ' '].includes(ev.key)) {
      releaseOnManual();
    }
  });

  // Keep pill aligned across resize, font/label width changes, and tab reveal
  if (typeof ResizeObserver === 'function' && listEl) {
    _ctx.railResizeObserver = new ResizeObserver(() => {
      syncRulesRail({ instant: true });
    });
    _ctx.railResizeObserver.observe(listEl);
  } else {
    window.addEventListener('resize', () => syncRulesRail({ instant: true }));
  }

  // Initial instant snap once mounted
  setActiveRailSection(_ctx.activeRailSection, { instant: true });
}

export function updateRailDirtyDots() {
  const rail = $('rules-rail');
  if (!rail) return;
  const dirty = new Set(store.getDirtySections());
  rail.querySelectorAll('.rail-link').forEach((btn) => {
    btn.classList.toggle('is-dirty', dirty.has(btn.dataset.section));
  });
}

export function jumpToSection(sectionId) {
  const target = $(sectionId);
  if (!target) return;
  const sec = target.getAttribute('data-rule-section');
  if (sec) {
    setActiveRailSection(sec, { instant: false });
    engageRailClickLock(sec);
  }
  target.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

export function jumpToCrypto({ enableEncryption = false } = {}) {
  if (enableEncryption) {
    store.setDraftPath('archive.encryption_enabled', true);
  }
  setDrawerOpen($('crypto-passphrase-drawer'), true);
  const sec = $('sec-crypto');
  if (sec) {
    setActiveRailSection('crypto', { instant: false });
    engageRailClickLock('crypto');
    sec.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
  window.setTimeout(() => {
    const inp = $('input-archive-passphrase');
    if (inp) inp.focus();
  }, 260);
}

/* ==========================================================================
   Validation & Save Handler
   ========================================================================== */

export function validateRulesUI() {
  const check = store.validateDraft();
  const msgEl = $('config-validation-msg');
  if (msgEl) {
    msgEl.textContent = check.valid ? '' : t(check.errorKey);
    msgEl.classList.toggle('is-hidden', check.valid);
  }
  return check.valid;
}

export async function handleSaveRulesConfig(ev) {
  if (ev) ev.preventDefault();
  if (!validateRulesUI()) {
    const check = store.validateDraft();
    if (check.errorKey) showToast(t(check.errorKey), 'warn');
    return false;
  }

  const res = await store.saveConfigPatch({
    sections: null,
    syncCloud: true,
    language: getLang(),
    refreshBootstrap: true,
  });

  if (res.ok) {
    const smtpPw = $('cfg-smtp-password');
    if (smtpPw) smtpPw.value = '';
    showToast(t('toast.config_saved'), 'ok');
    return true;
  }

  const errMsg = res.errorKey ? t(res.errorKey) : (res.detail || t('log.failed'));
  showToast(errMsg, 'danger');
  return false;
}

/* ==========================================================================
   Safe 3-Button @all Drill Confirmation & Post-Release IM Farewell Manager
   ========================================================================== */

function resolveImTargetEndpoint(item, draft) {
  const direct = String(item?.endpoint_url || '').trim();
  if (direct) return direct;
  if (item?.engine === 'onebot_v11') return '';
  const inherited = String(draft?.notifications?.astrbot_im?.api_url || '').trim();
  return inherited || 'http://127.0.0.1:6185';
}

function getImTargetReachability(item, draft) {
  const url = resolveImTargetEndpoint(item, draft);
  if (typeof classifyEndpointReachability === 'function') {
    return classifyEndpointReachability(url);
  }
  return String(item?.reachability || 'local_only');
}

function maskSingleIdSegment(raw) {
  const s = String(raw || '').trim();
  if (!s) return '--';
  if (s.length <= 4) return '****';
  if (s.length <= 6) return `${s.slice(0, 1)}***${s.slice(-1)}`;
  return `${s.slice(0, 3)}***${s.slice(-3)}`;
}

function formatImTargetIdDisplay(item) {
  const raw = String(item?.target_id || '').trim();
  if (!raw) return '--';
  const isPrivate = item?.target_type === 'private';
  const parts = raw.split(':');
  if (parts.length >= 3 && (parts[1] === 'GroupMessage' || parts[1] === 'FriendMessage')) {
    const plat = parts[0];
    const sid = parts.slice(2).join(':');
    return `${plat} · ${isPrivate ? maskSingleIdSegment(sid) : sid}`;
  }
  return isPrivate ? maskSingleIdSegment(raw) : raw;
}

async function confirmMentionAllDrill(kind = 'im') {
  if (typeof _ctx.confirmDialog !== 'function') {
    return { proceed: true, suppressMentions: true };
  }
  const titleKey = kind === 'webhook' ? 'wh_mentions.drill_confirm_title' : 'im_farewell.drill_confirm_title';
  const bodyKey = kind === 'webhook' ? 'wh_mentions.drill_confirm_desc' : 'im_farewell.drill_confirm_desc';
  const body = t(bodyKey);
  const choice = await _ctx.confirmDialog({
    title: t(titleKey),
    body,
    desc: body,
    confirmText: t('im_farewell.drill_safe_btn'),
    altText: t('im_farewell.drill_real_at_btn'),
    altTone: 'warn',
    cancelText: t('common.cancel'),
  });
  if (choice === 'confirm' || choice === true) {
    return { proceed: true, suppressMentions: true };
  }
  if (choice === 'alt') {
    return { proceed: true, suppressMentions: false };
  }
  return { proceed: false, suppressMentions: true };
}

async function runSingleImTargetTest(targetObj, { btnEl = null, resultBoxEl = null, rawTokenOverride = undefined } = {}) {
  const isGroup = targetObj?.target_type !== 'private';
  const hasMentionAll = isGroup && Boolean(targetObj?.mention_all);
  let suppressMentions = false;

  if (hasMentionAll) {
    const gate = await confirmMentionAllDrill('im');
    if (!gate.proceed) return { aborted: true, ok: false };
    suppressMentions = gate.suppressMentions;
  }

  if (btnEl) btnEl.disabled = true;
  try {
    const pending = store.getState().draft.pendingSecrets || {};
    const rawToken = rawTokenOverride !== undefined
      ? rawTokenOverride
      : (targetObj.token_secret_key && pending[targetObj.token_secret_key]
        ? pending[targetObj.token_secret_key]
        : '');
    const payload = {
      target: { ...targetObj },
      suppress_mentions: suppressMentions,
    };
    if (rawToken) payload.token = rawToken;

    const res = await apiTestImTarget(payload);
    const detail = (res.data && res.data.detail) || (res.ok ? 'OK' : t('log.failed'));
    if (resultBoxEl) {
      resultBoxEl.className = `proxy-test-result mono mt-8 ${res.ok ? 'is-ok' : 'is-danger'}`;
      resultBoxEl.textContent = detail;
    }
    if (res.ok) {
      showToast(t(suppressMentions ? 'im_farewell.toast_test_ok_suppressed' : 'im_farewell.toast_test_ok'), 'ok');
    } else {
      showToast(t('im_farewell.toast_test_fail', { detail }), 'danger');
    }
    return res;
  } catch (err) {
    showToast(t('im_farewell.toast_test_fail', { detail: String(err) }), 'danger');
    return { ok: false, detail: String(err) };
  } finally {
    if (btnEl) btnEl.disabled = false;
  }
}

function buildReachabilityBadge(reach) {
  const badge = document.createElement('span');
  badge.setAttribute('tabindex', '0');
  if (reach === 'public_https') {
    badge.className = 'tag tag-ok mono reach-pill is-cloud';
    badge.appendChild(createIcon('cloud', { size: 11 }));
    const lbl = document.createElement('span');
    lbl.textContent = t('im_farewell.reach_cloud');
    badge.appendChild(lbl);
    setTooltip(badge, {
      title: t('tip.reachability_cloud.title'),
      body: t('tip.reachability_cloud.body'),
      tone: 'ok',
    });
    return badge;
  }
  if (reach === 'public_http') {
    badge.className = 'tag tag-warn mono reach-pill is-http';
    badge.appendChild(createIcon('alert-triangle', { size: 11 }));
    const lbl = document.createElement('span');
    lbl.textContent = t('im_farewell.reach_http');
    badge.appendChild(lbl);
    setTooltip(badge, {
      title: t('tip.reachability_http.title'),
      body: t('tip.reachability_http.body'),
      tone: 'warn',
    });
    return badge;
  }
  if (reach === 'invalid') {
    badge.className = 'tag tag-danger mono reach-pill is-invalid';
    badge.appendChild(createIcon('alert-triangle', { size: 11 }));
    const lbl = document.createElement('span');
    lbl.textContent = t('im_farewell.reach_invalid');
    badge.appendChild(lbl);
    setTooltip(badge, {
      title: t('tip.reachability_local.title'),
      body: t('tip.reachability_local.body'),
      tone: 'danger',
    });
    return badge;
  }
  badge.className = 'tag tag-warn mono reach-pill is-local';
  badge.appendChild(createIcon('laptop', { size: 11 }));
  const lbl = document.createElement('span');
  lbl.textContent = t('im_farewell.reach_local');
  badge.appendChild(lbl);
  setTooltip(badge, {
    title: t('tip.reachability_local.title'),
    body: t('tip.reachability_local.body'),
    tone: 'warn',
  });
  return badge;
}

function renderImCloudNudge() {
  const nudge = $('im-cloud-nudge');
  if (!nudge) return;
  const draft = store.getState().draft;
  const notif = draft.notifications || {};
  const imTargets = Array.isArray(notif.post_release_im_targets) ? notif.post_release_im_targets : [];
  const contacts = Array.isArray(notif.post_release_contacts) ? notif.post_release_contacts : [];
  const emails = Array.isArray(notif.post_release_emails) ? notif.post_release_emails : [];
  const hasSmtpHost = Boolean(String(notif.email?.smtp_host || '').trim());

  let localOnlyImCount = 0;
  let cloudImCount = 0;
  imTargets.forEach((item) => {
    if (!item || item.enabled === false) return;
    if (getImTargetReachability(item, draft) === 'public_https') {
      cloudImCount += 1;
    } else {
      localOnlyImCount += 1;
    }
  });

  const enabledContactsCount = contacts.filter((c) => {
    if (!c || c.enabled === false) return false;
    const rawUrl = String(c.url || '').trim();
    if (rawUrl && classifyEndpointReachability(rawUrl) === 'local_only') return false;
    return true;
  }).length;
  const emailCount = hasSmtpHost ? emails.filter((e) => String(e || '').trim()).length : 0;
  const totalCloudChannels = enabledContactsCount + emailCount + cloudImCount;

  nudge.classList.toggle('is-hidden', !(localOnlyImCount >= 1 && totalCloudChannels === 0));
}

function renderImTargetsList() {
  const container = $('im-targets-list');
  if (!container) return;
  const draft = store.getState().draft;
  const targets = Array.isArray(draft.notifications.post_release_im_targets)
    ? draft.notifications.post_release_im_targets
    : [];
  clearEl(container);

  if (!targets.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-line mono';
    empty.textContent = t('im_farewell.empty');
    container.appendChild(empty);
    renderImCloudNudge();
    return;
  }

  targets.forEach((item, idx) => {
    const enabled = item.enabled !== false;
    const isPrivate = item.target_type === 'private';
    const isOneBot = item.engine === 'onebot_v11';
    const reach = getImTargetReachability(item, draft);

    const row = document.createElement('div');
    row.className = `channel-row im-target-row ${enabled ? 'is-enabled' : 'is-disabled'} ${reach === 'public_https' ? 'is-cloud' : 'is-local'}`;

    // Row 1: Left (Status LED + Kind + Label + Engine) | Right (Reachability Badge)
    const topRow = document.createElement('div');
    topRow.className = 'im-target-top';

    const headLeft = document.createElement('div');
    headLeft.className = 'im-target-head-left';

    const led = document.createElement('span');
    led.className = `led ${enabled ? 'led-ok' : 'led-idle'}`;
    led.setAttribute('aria-hidden', 'true');
    headLeft.appendChild(led);

    const kindBadge = document.createElement('span');
    kindBadge.className = `tag ${isPrivate ? 'tag-neutral' : 'tag-info'}`;
    kindBadge.appendChild(createIcon(isPrivate ? 'message-circle' : 'users', { size: 11 }));
    const kindLbl = document.createElement('span');
    kindLbl.textContent = t(isPrivate ? 'im_farewell.kind_private' : 'im_farewell.kind_group');
    kindBadge.appendChild(kindLbl);
    headLeft.appendChild(kindBadge);

    const nameEl = document.createElement('span');
    nameEl.className = 'channel-name';
    nameEl.textContent = item.label || item.target_id || t(isPrivate ? 'im_farewell.kind_private' : 'im_farewell.kind_group');
    headLeft.appendChild(nameEl);

    const engineBadge = document.createElement('span');
    engineBadge.className = 'tag tag-neutral mono';
    engineBadge.textContent = t(isOneBot ? 'im_farewell.engine_onebot' : 'im_farewell.engine_astrbot');
    headLeft.appendChild(engineBadge);

    topRow.appendChild(headLeft);
    topRow.appendChild(buildReachabilityBadge(reach));

    // Row 2: Masked/Group ID + Mention/Template Mini-Tags | Actions
    const bottomRow = document.createElement('div');
    bottomRow.className = 'im-target-bottom';

    const metaWrap = document.createElement('div');
    metaWrap.className = 'im-target-meta';

    const idEl = document.createElement('span');
    idEl.className = 'im-target-id-label mono';
    idEl.textContent = formatImTargetIdDisplay(item);
    metaWrap.appendChild(idEl);

    if (!isPrivate && item.mention_all) {
      const atAllTag = document.createElement('span');
      atAllTag.className = 'im-mention-pill is-all mono';
      atAllTag.appendChild(createIcon('at-sign', { size: 10 }));
      const txt = document.createElement('span');
      txt.textContent = t('im_farewell.badge_mention_all').replace(/^@/, '');
      atAllTag.appendChild(txt);
      metaWrap.appendChild(atAllTag);
    }

    const mentionUsers = Array.isArray(item.mention_users) ? item.mention_users.filter(Boolean) : [];
    if (!isPrivate && mentionUsers.length > 0) {
      const atUsersTag = document.createElement('span');
      atUsersTag.className = 'im-mention-pill mono';
      atUsersTag.appendChild(createIcon('at-sign', { size: 10 }));
      const txt = document.createElement('span');
      txt.textContent = t('im_farewell.badge_mention_users', { n: mentionUsers.length }).replace(/^@/, '');
      atUsersTag.appendChild(txt);
      metaWrap.appendChild(atUsersTag);
    }

    if (String(item.custom_message || '').trim()) {
      const customTag = document.createElement('span');
      customTag.className = 'tag tag-neutral';
      customTag.appendChild(createIcon('file-text', { size: 10 }));
      const txt = document.createElement('span');
      txt.textContent = t('im_farewell.badge_custom_msg');
      customTag.appendChild(txt);
      metaWrap.appendChild(customTag);
    }

    const actions = document.createElement('div');
    actions.className = 'channel-actions';

    const btnTest = document.createElement('button');
    btnTest.type = 'button';
    btnTest.className = 'hw-btn hw-btn-micro';
    btnTest.appendChild(createIcon('send', { size: 11 }));
    const testLbl = document.createElement('span');
    testLbl.textContent = t('im_farewell.btn_drill_test');
    btnTest.appendChild(testLbl);
    btnTest.addEventListener('click', () => runSingleImTargetTest(item, { btnEl: btnTest }));

    const btnEdit = document.createElement('button');
    btnEdit.type = 'button';
    btnEdit.className = 'hw-btn hw-btn-micro';
    btnEdit.appendChild(createIcon('edit', { size: 11 }));
    const editLbl = document.createElement('span');
    editLbl.textContent = t('common.edit');
    btnEdit.appendChild(editLbl);
    btnEdit.addEventListener('click', () => openImTargetModal(item, idx));

    const btnDel = document.createElement('button');
    btnDel.type = 'button';
    btnDel.className = 'hw-btn hw-btn-micro hw-btn-danger-outline';
    btnDel.appendChild(createIcon('trash', { size: 11 }));
    const delLbl = document.createElement('span');
    delLbl.textContent = t('common.delete');
    btnDel.appendChild(delLbl);
    btnDel.addEventListener('click', () => {
      store.updateDraft((d) => {
        const list = d.notifications.post_release_im_targets;
        if (Array.isArray(list)) list.splice(idx, 1);
      });
    });

    actions.appendChild(btnTest);
    actions.appendChild(btnEdit);
    actions.appendChild(btnDel);

    bottomRow.appendChild(metaWrap);
    bottomRow.appendChild(actions);

    row.appendChild(topRow);
    row.appendChild(bottomRow);
    container.appendChild(row);
  });

  renderImCloudNudge();
}

/* ==========================================================================
   10-Platform Webhook & Post-Release Contact Manager (Custom .provider-grid!)
   ========================================================================== */

function renderWebhookMentionChips() {
  const rack = $('wh-mention-chips');
  if (!rack) return;
  clearEl(rack);
  if (!_ctx.whMentionUsers.length) {
    const empty = document.createElement('span');
    empty.className = 'empty-line mono';
    empty.textContent = t('wh_mentions.mention_users_empty');
    rack.appendChild(empty);
    return;
  }
  _ctx.whMentionUsers.forEach((uid, idx) => {
    const chip = document.createElement('span');
    chip.className = 'group-chip mono';
    const txt = document.createElement('span');
    txt.textContent = uid.startsWith('@') ? uid : `@${uid}`;
    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'chip-del';
    delBtn.setAttribute('aria-label', `${t('common.delete')} ${uid}`);
    delBtn.appendChild(createIcon('x', { size: 12 }));
    delBtn.addEventListener('click', () => {
      _ctx.whMentionUsers.splice(idx, 1);
      renderWebhookMentionChips();
    });
    chip.appendChild(txt);
    chip.appendChild(delBtn);
    rack.appendChild(chip);
  });
}

function addWebhookMentionFromInput() {
  const inp = $('wh-mention-users-input');
  if (!inp) return;
  const raw = String(inp.value || '').trim();
  if (!raw) return;
  const entries = raw.split(/[\s,，]+/).map((s) => s.trim()).filter(Boolean);
  let changed = false;
  entries.forEach((val) => {
    if (!_ctx.whMentionUsers.includes(val)) {
      _ctx.whMentionUsers.push(val);
      changed = true;
    }
  });
  inp.value = '';
  if (changed) renderWebhookMentionChips();
}

function renderProviderGrid() {
  const grid = $('wh-provider-grid');
  if (!grid) return;
  clearEl(grid);
  const providers = listWebhookProviders();
  providers.forEach((p) => {
    const tile = document.createElement('button');
    tile.type = 'button';
    tile.className = `provider-tile${_ctx.whSelectedProvider === p.id ? ' is-selected' : ''}`;
    tile.setAttribute('role', 'radio');
    tile.setAttribute('aria-checked', _ctx.whSelectedProvider === p.id ? 'true' : 'false');
    tile.dataset.provider = p.id;
    tile.appendChild(createIcon('send', { size: 12 }));
    const lbl = document.createElement('span');
    lbl.textContent = p.label;
    tile.appendChild(lbl);
    tile.addEventListener('click', () => {
      _ctx.whSelectedProvider = p.id;
      grid.querySelectorAll('.provider-tile').forEach((b) => {
        const sel = b.dataset.provider === p.id;
        b.classList.toggle('is-selected', sel);
        b.setAttribute('aria-checked', sel ? 'true' : 'false');
      });
      syncWebhookModalProviderFields();
    });
    grid.appendChild(tile);
  });
}

function syncWebhookModalProviderFields() {
  const meta = getWebhookMeta(_ctx.whSelectedProvider);
  const lang = getLang();
  const urlEl = $('wh-url');
  const hintEl = $('wh-provider-hint');
  const chatWrap = $('wh-chat-id-wrap');
  const secWrap = $('wh-secret-wrap');
  if (urlEl) urlEl.placeholder = meta.urlPlaceholder;
  if (hintEl) hintEl.textContent = meta.hint[lang] || meta.hint.en;
  if (chatWrap) chatWrap.classList.toggle('is-hidden', !meta.needsChatId);
  if (secWrap) secWrap.classList.toggle('is-hidden', !meta.needsSecret && _ctx.whSelectedProvider !== 'generic');

  // Dynamic Cloud Webhook Mention Controls
  const ms = meta.mentionSupport || null;
  const mentionsWrap = $('wh-mentions-wrap');
  const mentionAllWrap = $('wh-mention-all-wrap');
  const mentionHintEl = $('wh-mention-hint');
  const mentionInp = $('wh-mention-users-input');
  if (mentionsWrap) {
    mentionsWrap.classList.toggle('is-hidden', !ms);
  }
  if (mentionAllWrap) {
    mentionAllWrap.classList.toggle('is-hidden', !(ms && ms.all));
  }
  if (mentionHintEl) {
    if (ms && ms.hint) {
      mentionHintEl.textContent = typeof ms.hint === 'string'
        ? ms.hint
        : (ms.hint[lang] || ms.hint.en || '');
    } else {
      mentionHintEl.textContent = '';
    }
  }
  if (mentionInp && ms) {
    const rawPh = ms.userPlaceholder || ms.placeholder;
    if (rawPh) {
      mentionInp.placeholder = typeof rawPh === 'string'
        ? rawPh
        : (rawPh[lang] || rawPh.en || t('wh_mentions.mention_users_placeholder'));
    } else {
      mentionInp.placeholder = t('wh_mentions.mention_users_placeholder');
    }
  }
}

function openWebhookModal(mode, index) {
  _ctx.whModalMode = mode;
  _ctx.whEditIndex = index;
  const draft = store.getState().draft;
  const arr = mode === 'contact' ? draft.notifications.post_release_contacts : draft.notifications.webhooks;
  const existing = index >= 0 ? arr[index] : null;

  const titleEl = $('modal-webhook-title');
  if (titleEl) {
    const titleKey = mode === 'contact'
      ? (existing ? 'modal.webhook_contact_edit' : 'modal.webhook_contact_add')
      : (existing ? 'modal.webhook_title_edit' : 'modal.webhook_title_add');
    titleEl.textContent = t(titleKey);
  }

  _ctx.whSelectedProvider = existing ? (existing.provider || 'generic') : 'telegram';
  _ctx.whMentionUsers = Array.isArray(existing?.mention_users) ? [...existing.mention_users] : [];
  renderProviderGrid();

  const setVal = (id, v) => {
    const el = $(id);
    if (el) el.value = v;
  };
  setVal('wh-name', existing ? (existing.name || '') : '');
  // Never pre-fill a server-masked URL into the raw input; keep blank to preserve stored secret
  setVal('wh-url', existing && existing.url ? existing.url : '');
  setVal('wh-chat-id', existing ? (existing.chat_id || '') : '');
  setVal('wh-mention-users-input', '');
  const pendingSec = existing && existing.secret_key && draft.pendingSecrets[existing.secret_key]
    ? draft.pendingSecrets[existing.secret_key]
    : '';
  setVal('wh-secret', pendingSec);

  const mentionAllEl = $('wh-mention-all');
  if (mentionAllEl) mentionAllEl.checked = Boolean(existing?.mention_all);
  const fallbackEl = $('wh-fallback-no-mention');
  if (fallbackEl) fallbackEl.checked = existing ? existing.fallback_without_mention !== false : true;
  renderWebhookMentionChips();

  const savedHintEl = $('wh-url-saved-hint');
  if (savedHintEl) {
    const hasSavedUrl = Boolean(existing && (existing.has_url || existing.url_secret_key) && !existing.url);
    if (hasSavedUrl) {
      const hintKey = 'rules.wh_url_saved_hint';
      const translated = t(hintKey);
      const hintCopy = translated !== hintKey
        ? translated
        : (getLang() === 'en'
          ? 'Encrypted URL saved (leave blank to keep existing, or enter a new URL to replace).'
          : '已加密存储（留空则保持原地址，输入新地址将覆盖）');
      const preview = existing.url_masked ? `${existing.url_masked} · ` : '';
      savedHintEl.textContent = `${preview}${hintCopy}`;
      savedHintEl.classList.remove('is-hidden');
    } else {
      savedHintEl.textContent = '';
      savedHintEl.classList.add('is-hidden');
    }
  }

  const enEl = $('wh-enabled');
  if (enEl) enEl.checked = existing ? existing.enabled !== false : true;
  const resEl = $('wh-test-result');
  if (resEl) resEl.classList.add('is-hidden');

  syncWebhookModalProviderFields();
  openModal('modal-webhook', { initialFocus: 'wh-name' });
}

function buildWebhookFromModal() {
  const provider = (_ctx.whSelectedProvider || 'generic').trim().toLowerCase();
  const meta = getWebhookMeta(provider);
  const ms = meta.mentionSupport || null;
  const name = ($('wh-name')?.value || '').trim() || provider;
  const url = ($('wh-url')?.value || '').trim();
  const chatId = ($('wh-chat-id')?.value || '').trim();
  const rawSecret = ($('wh-secret')?.value || '').trim();
  const enabled = Boolean($('wh-enabled')?.checked);

  // Flush any un-submitted user entry in mention input
  const pendingMentionRaw = ($('wh-mention-users-input')?.value || '').trim();
  const mentionUsers = [..._ctx.whMentionUsers];
  if (pendingMentionRaw && ms && ms.users) {
    pendingMentionRaw.split(/[\s,，]+/).map((s) => s.trim()).filter(Boolean).forEach((val) => {
      if (!mentionUsers.includes(val)) mentionUsers.push(val);
    });
  }

  const draft = store.getState().draft;
  const arr = _ctx.whModalMode === 'contact' ? draft.notifications.post_release_contacts : draft.notifications.webhooks;
  const existing = _ctx.whEditIndex >= 0 ? arr[_ctx.whEditIndex] : null;

  let secretKey = existing && existing.secret_key ? existing.secret_key : '';
  if (rawSecret && !secretKey) {
    secretKey = `wh_${_ctx.whModalMode}_${provider}_${Date.now().toString(36)}`;
  }

  const hasExistingSavedUrl = Boolean(existing && (existing.has_url || existing.url_secret_key));
  const preservedMasked = existing && existing.url_masked ? existing.url_masked : '';

  return {
    configObj: {
      name,
      provider,
      enabled,
      url,
      url_secret_key: existing && existing.url_secret_key ? existing.url_secret_key : '',
      url_masked: url ? maskUrlDisplay(url) : preservedMasked,
      has_url: Boolean(url) || hasExistingSavedUrl,
      secret_key: secretKey,
      chat_id: chatId,
      events: existing && Array.isArray(existing.events) ? existing.events : [],
      timeout_seconds: (existing && existing.timeout_seconds) || 20,
      mention_all: Boolean(ms && ms.all && $('wh-mention-all')?.checked),
      mention_users: ms && ms.users ? mentionUsers : [],
      custom_message: existing && existing.custom_message ? existing.custom_message : '',
      fallback_without_mention: $('wh-fallback-no-mention') ? Boolean($('wh-fallback-no-mention').checked) : true,
    },
    rawSecret,
  };
}

async function runSingleWebhookTest(whObj, btnEl, resultBoxEl, rawSecretOverride) {
  const meta = getWebhookMeta(whObj?.provider);
  const hasMentionAll = Boolean(meta?.mentionSupport?.all && whObj?.mention_all);
  let suppressMentions = false;

  if (hasMentionAll) {
    const gate = await confirmMentionAllDrill('webhook');
    if (!gate.proceed) return;
    suppressMentions = gate.suppressMentions;
  }

  if (btnEl) btnEl.disabled = true;
  try {
    const pending = store.getState().draft.pendingSecrets || {};
    const payload = { ...whObj };
    const rawSec = rawSecretOverride !== undefined
      ? rawSecretOverride
      : (whObj.secret_key && pending[whObj.secret_key] ? pending[whObj.secret_key] : '');
    if (rawSec) payload.secret = rawSec;
    const testFn = typeof api.apiTestWebhook === 'function' ? api.apiTestWebhook : api.testWebhook;
    const res = await testFn(payload, { suppressMentions, suppress_mentions: suppressMentions });
    const detail = (res.data && res.data.detail) || (res.ok ? 'OK' : t('log.failed'));
    if (resultBoxEl) {
      resultBoxEl.className = `proxy-test-result mono mt-12 ${res.ok ? 'is-ok' : 'is-danger'}`;
      resultBoxEl.textContent = detail;
    }
    if (res.ok) showToast(t('toast.webhook_test_ok'), 'ok');
    else showToast(t('toast.webhook_test_fail', { detail }), 'danger');
  } catch (err) {
    showToast(t('toast.webhook_test_fail', { detail: String(err) }), 'danger');
  } finally {
    if (btnEl) btnEl.disabled = false;
  }
}

function renderWebhookList(mode) {
  const container = $(mode === 'contact' ? 'contacts-list' : 'webhook-list');
  if (!container) return;
  const draft = store.getState().draft;
  const arr = mode === 'contact' ? draft.notifications.post_release_contacts : draft.notifications.webhooks;
  clearEl(container);

  if (!arr.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-line mono';
    empty.textContent = t(mode === 'contact' ? 'rules.contacts_empty' : 'rules.webhooks_empty');
    container.appendChild(empty);
    return;
  }

  arr.forEach((item, idx) => {
    const row = document.createElement('div');
    row.className = 'channel-row';

    const info = document.createElement('div');
    info.className = 'channel-info';

    const led = document.createElement('span');
    led.className = `led ${item.enabled !== false ? 'led-ok' : 'led-idle'}`;
    led.setAttribute('aria-hidden', 'true');

    const meta = getWebhookMeta(item.provider);
    const badge = document.createElement('span');
    badge.className = 'tag tag-neutral mono';
    badge.textContent = (meta.label[getLang()] || String(item.provider || 'generic')).toUpperCase();

    const nameEl = document.createElement('span');
    nameEl.className = 'channel-name';
    nameEl.textContent = item.name || item.provider || 'webhook';

    const urlEl = document.createElement('span');
    urlEl.className = 'channel-url mono';
    urlEl.textContent = item.url
      ? maskUrlDisplay(item.url)
      : (item.url_masked || (item.has_url ? '••••••••' : '--'));

    info.appendChild(led);
    info.appendChild(badge);
    info.appendChild(nameEl);
    info.appendChild(urlEl);

    if (meta.mentionSupport?.all && item.mention_all) {
      const atAllChip = document.createElement('span');
      atAllChip.className = 'im-mention-pill is-all mono';
      atAllChip.appendChild(createIcon('at-sign', { size: 10 }));
      const txt = document.createElement('span');
      txt.textContent = t('wh_mentions.badge_all').replace(/^@/, '');
      atAllChip.appendChild(txt);
      info.appendChild(atAllChip);
    }

    const mUsers = Array.isArray(item.mention_users) ? item.mention_users.filter(Boolean) : [];
    if (meta.mentionSupport?.users && mUsers.length > 0) {
      const atUsersChip = document.createElement('span');
      atUsersChip.className = 'im-mention-pill mono';
      atUsersChip.appendChild(createIcon('at-sign', { size: 10 }));
      const txt = document.createElement('span');
      txt.textContent = t('wh_mentions.badge_users', { n: mUsers.length }).replace(/^@/, '');
      atUsersChip.appendChild(txt);
      info.appendChild(atUsersChip);
    }

    const actions = document.createElement('div');
    actions.className = 'channel-actions';

    const btnTest = document.createElement('button');
    btnTest.type = 'button';
    btnTest.className = 'hw-btn hw-btn-micro';
    btnTest.textContent = t('common.test');
    btnTest.addEventListener('click', () => runSingleWebhookTest(item, btnTest));

    const btnEdit = document.createElement('button');
    btnEdit.type = 'button';
    btnEdit.className = 'hw-btn hw-btn-micro';
    btnEdit.appendChild(createIcon('edit', { size: 11 }));
    const editLbl = document.createElement('span');
    editLbl.textContent = t('common.edit');
    btnEdit.appendChild(editLbl);
    btnEdit.addEventListener('click', () => openWebhookModal(mode, idx));

    const btnDel = document.createElement('button');
    btnDel.type = 'button';
    btnDel.className = 'hw-btn hw-btn-micro hw-btn-danger-outline';
    btnDel.appendChild(createIcon('trash', { size: 11 }));
    const delLbl = document.createElement('span');
    delLbl.textContent = t('common.delete');
    btnDel.appendChild(delLbl);
    btnDel.addEventListener('click', () => {
      store.updateDraft((d) => {
        const list = mode === 'contact' ? d.notifications.post_release_contacts : d.notifications.webhooks;
        list.splice(idx, 1);
      });
    });

    actions.appendChild(btnTest);
    actions.appendChild(btnEdit);
    actions.appendChild(btnDel);

    row.appendChild(info);
    row.appendChild(actions);
    container.appendChild(row);
  });
}

/* ==========================================================================
   Passphrase, Proxy & Scheduled Tasks Actions
   ========================================================================== */

function updatePassphraseStrengthUI() {
  const inp = $('input-archive-passphrase');
  const bar = $('passphrase-strength-bar');
  const lbl = $('passphrase-strength-label');
  const info = evaluatePassphraseStrength(inp ? inp.value : '');
  if (bar) bar.className = `strength-fill ${info.cls}`;
  if (lbl) lbl.textContent = t(info.key);
}

async function handleSavePassphrase() {
  const inp = $('input-archive-passphrase');
  const pass = inp ? inp.value : '';
  if (pass.length < 8) {
    showToast(t('err.empty_passphrase'), 'warn');
    return;
  }
  const btn = $('btn-save-passphrase');
  if (btn) btn.disabled = true;
  const res = await api.savePassphrase({ passphrase: pass, clear: false });
  if (btn) btn.disabled = false;
  if (inp) inp.value = '';
  updatePassphraseStrengthUI();

  if (res.ok) {
    showToast(t('toast.passphrase_saved'), 'ok');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(false, true);
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

async function handleClearPassphrase() {
  const ok = _ctx.confirmDialog
    ? await _ctx.confirmDialog({
        title: t('confirm.clear_pass_title'),
        desc: t('confirm.clear_pass_desc'),
        danger: true,
      })
    : true;
  if (!ok) return;

  const res = await api.savePassphrase({ clear: true });
  if (res.ok) {
    store.setDraftPath('archive.encryption_enabled', false);
    setDrawerOpen($('crypto-passphrase-drawer'), false);
    showToast(t('toast.passphrase_cleared'), 'ok');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(false, true);
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

async function handleTestGithub() {
  const btn = $('btn-test-github');
  if (btn) {
    btn.disabled = true;
    btn.classList.add('is-loading');
  }
  const gh = store.getState().draft.github;
  let res;
  try {
    res = await api.postAction('test-github', {
      proxy_mode: gh.proxy_mode,
      proxy_url: gh.proxy_mode === 'custom' ? gh.proxy_url.trim() : '',
    });
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.classList.remove('is-loading');
    }
  }

  const box = $('proxy-test-result');
  if (box && res) {
    const d = res.data || {};
    const ok = Boolean(res.ok && d.ok !== false);
    box.className = `proxy-test-result mono ${ok ? 'is-ok' : 'is-danger'}`;
    const latency = isFiniteNum(d.latency_ms) ? `${Math.round(d.latency_ms)} ms` : '';
    const proxyUsed = d.proxy_used ? ` · ${d.proxy_used}` : '';
    box.textContent = `${ok ? t('audit.gate_pass') : t('audit.gate_fail')} ${latency}${proxyUsed} · ${d.detail || d.error || ''}`;
  }
}

function isTaskReadyEntry(tk) {
  if (!tk) return false;
  if (tk.exists === false) return false;
  const s = String(tk.state || tk.status || '').trim().toLowerCase();
  return s === 'ready' || s === 'running' || s === 'active' || s === 'installed' || s === 'registered';
}

function getWebAutostartState() {
  const raw = store.getState().bootstrap?.web_autostart;
  if (raw && typeof raw === 'object') {
    const supported = raw.supported !== false;
    const installed = supported && Boolean(raw.installed);
    const enabled = supported && Boolean(raw.enabled);
    return {
      supported,
      installed,
      enabled,
      status: String(raw.status || (supported ? (enabled ? 'Ready' : 'missing') : 'unsupported')),
      name: String(raw.name || 'AstrBotDeadmanWebConsole'),
      provider: String(raw.provider || ''),
      detail: String(raw.detail || ''),
      last_run: String(raw.last_run || ''),
      next_run: String(raw.next_run || ''),
    };
  }
  return {
    supported: false,
    installed: false,
    enabled: false,
    status: 'missing',
    name: 'AstrBotDeadmanWebConsole',
    provider: '',
    detail: '',
    last_run: '',
    next_run: '',
  };
}

function setAutostartBadge(badgeEl, ledEl, textEl, { label, tagClass, ledClass }) {
  if (badgeEl) badgeEl.className = `tag mono autostart-status-badge ${tagClass}`;
  if (ledEl) ledEl.className = `led ${ledClass}`;
  if (textEl) textEl.textContent = label;
}

function renderWebhookPairingHint() {
  const drawer = $('webhook-keepalive-hint-drawer');
  if (!drawer) return;
  const st = store.getState();
  const webhookOn = Boolean(st.draft.activity.webhook_keepalive_enabled);
  const webAuto = getWebAutostartState();
  const shouldShow = Boolean(st.bootstrap) && webhookOn && webAuto.supported && !webAuto.enabled;
  setDrawerOpen(drawer, shouldShow);
}

function jumpToWebAutostart() {
  setActiveRailSection('tasks', { instant: false });
  engageRailClickLock('tasks');
  const card = $('autostart-card-web') || $('sec-tasks');
  if (card) {
    card.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
  if (card && card.id === 'autostart-card-web') {
    card.classList.remove('is-highlight-pulse');
    void card.offsetWidth;
    card.classList.add('is-highlight-pulse');
    if (_ctx.webHighlightTimer !== null) {
      window.clearTimeout(_ctx.webHighlightTimer);
    }
    _ctx.webHighlightTimer = window.setTimeout(() => {
      card.classList.remove('is-highlight-pulse');
      _ctx.webHighlightTimer = null;
    }, 2000);
  }
  window.setTimeout(() => {
    const inp = $('cfg-autostart-web');
    if (inp && !inp.disabled) inp.focus({ preventScroll: true });
  }, 360);
}

async function handleAutostartToggle(scope, install) {
  const normScope = scope === 'web' ? 'web' : 'guardian';
  if (_ctx.autostartBusy[normScope]) return;

  if (normScope === 'guardian' && !install && _ctx.confirmDialog) {
    const ok = await _ctx.confirmDialog({
      title: t('confirm.uninstall_tasks_title'),
      desc: t('confirm.uninstall_tasks_desc'),
      danger: true,
    });
    if (!ok) {
      renderTasks();
      return;
    }
  }

  _ctx.autostartBusy[normScope] = true;
  renderTasks();

  try {
    const res = await api.manageTasks(Boolean(install), normScope);
    if (res.ok) {
      const toastKey = normScope === 'web'
        ? (install ? 'toast.web_autostart_enabled' : 'toast.web_autostart_disabled')
        : (install ? 'toast.guardian_enabled' : 'toast.guardian_disabled');
      showToast(t(toastKey), 'ok');
      if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(false, true);
    } else {
      const detail = (res.data && (res.data.message || res.data.detail)) || t('log.failed');
      showToast(detail, 'danger');
    }
  } catch (err) {
    showToast(String(err || t('log.failed')), 'danger');
  } finally {
    _ctx.autostartBusy[normScope] = false;
    renderTasks();
  }
}

/* ==========================================================================
   Renderers (Fully Driven by Reactive Store!)
   ========================================================================== */

export function renderTasks() {
  const st = store.getState();
  const tasks = Array.isArray(st.tasks) ? st.tasks : [];
  const webAuto = getWebAutostartState();

  const isGuardianDaemon = tasks.length > 0 && tasks.every((tk) => String(tk.provider || '').toLowerCase() === 'daemon');
  const totalGuardian = tasks.length;
  const readyGuardian = tasks.filter(isTaskReadyEntry).length;
  const guardianPartial = !isGuardianDaemon && totalGuardian > 0 && readyGuardian > 0 && readyGuardian < totalGuardian;
  const guardianEnabled = !isGuardianDaemon && totalGuardian > 0 && readyGuardian > 0;

  // --- Switch 1: Silent Boot Guardian ---
  const gCard = $('autostart-card-guardian');
  const gInput = $('cfg-autostart-guardian');
  const gBadge = $('autostart-guardian-badge');
  const gLed = $('autostart-guardian-led');
  const gStatus = $('autostart-guardian-status');
  const gBusy = Boolean(_ctx.autostartBusy.guardian);

  if (gCard) {
    gCard.classList.toggle('is-enabled', (guardianEnabled && !guardianPartial) || (isGuardianDaemon && readyGuardian > 0));
    gCard.classList.toggle('is-partial', guardianPartial);
    gCard.classList.toggle('is-unsupported', isGuardianDaemon);
    setTooltip(gCard, {
      title: t('rules.autostart.guardian_tip_title'),
      body: t('rules.autostart.guardian_tip_body'),
      meta: t('rules.autostart.guardian_tip_meta'),
      tone: guardianPartial ? 'warn' : 'ok',
    });
  }
  if (gInput) {
    gInput.disabled = gBusy || isGuardianDaemon;
    gInput.checked = isGuardianDaemon ? readyGuardian > 0 : guardianEnabled;
  }
  if (gBusy) {
    setAutostartBadge(gBadge, gLed, gStatus, {
      label: t('rules.autostart.status_busy'),
      tagClass: 'tag-info',
      ledClass: 'led-info led-pulse',
    });
  } else if (isGuardianDaemon) {
    setAutostartBadge(gBadge, gLed, gStatus, {
      label: t('rules.autostart.status_container'),
      tagClass: 'tag-neutral',
      ledClass: readyGuardian > 0 ? 'led-ok' : 'led-idle',
    });
  } else if (guardianPartial) {
    setAutostartBadge(gBadge, gLed, gStatus, {
      label: t('rules.autostart.status_partial', { ok: readyGuardian, total: totalGuardian }),
      tagClass: 'tag-warn',
      ledClass: 'led-warn led-pulse',
    });
  } else if (guardianEnabled) {
    setAutostartBadge(gBadge, gLed, gStatus, {
      label: t('rules.autostart.status_ready'),
      tagClass: 'tag-ok',
      ledClass: 'led-ok',
    });
  } else {
    setAutostartBadge(gBadge, gLed, gStatus, {
      label: t('rules.autostart.status_off'),
      tagClass: 'tag-neutral',
      ledClass: 'led-idle',
    });
  }

  // Show prominent repair button whenever Guardian tasks are partially registered (e.g. 1/2)
  const repairBtn = $('btn-tasks-repair');
  if (repairBtn) {
    repairBtn.classList.toggle('is-hidden', !guardianPartial);
    repairBtn.disabled = gBusy;
  }
  const reinstallBtn = $('btn-tasks-reinstall');
  if (reinstallBtn) {
    reinstallBtn.classList.toggle('is-hidden', isGuardianDaemon);
    reinstallBtn.disabled = gBusy;
  }

  // --- Switch 2: Silent Boot Web Console (Optional) ---
  const wCard = $('autostart-card-web');
  const wInput = $('cfg-autostart-web');
  const wBadge = $('autostart-web-badge');
  const wLed = $('autostart-web-led');
  const wStatus = $('autostart-web-status');
  const wDesc = $('autostart-web-desc');
  const wBusy = Boolean(_ctx.autostartBusy.web);
  const wSupported = webAuto.supported;
  const wEnabled = wSupported && webAuto.enabled;

  if (wCard) {
    wCard.classList.toggle('is-enabled', wEnabled);
    wCard.classList.toggle('is-unsupported', !wSupported);
    if (wSupported) {
      setTooltip(wCard, {
        title: t('rules.autostart.web_tip_title'),
        body: t('rules.autostart.web_tip_body'),
        meta: t('rules.autostart.web_tip_meta'),
        tone: 'info',
      });
    } else {
      setTooltip(wCard, {
        title: t('rules.autostart.web_tip_unsupported_title'),
        body: t('rules.autostart.web_tip_unsupported_body'),
        meta: webAuto.detail || '',
        tone: 'warn',
      });
    }
  }
  if (wDesc) {
    wDesc.textContent = wSupported
      ? t('rules.autostart.web_desc')
      : t('rules.autostart.web_desc_unsupported');
  }
  if (wInput) {
    wInput.disabled = wBusy || !wSupported;
    wInput.checked = wEnabled;
  }
  if (wBusy) {
    setAutostartBadge(wBadge, wLed, wStatus, {
      label: t('rules.autostart.status_busy'),
      tagClass: 'tag-info',
      ledClass: 'led-info led-pulse',
    });
  } else if (!wSupported) {
    setAutostartBadge(wBadge, wLed, wStatus, {
      label: t('rules.autostart.status_container'),
      tagClass: 'tag-neutral',
      ledClass: 'led-idle',
    });
  } else if (wEnabled) {
    setAutostartBadge(wBadge, wLed, wStatus, {
      label: t('rules.autostart.status_ready'),
      tagClass: 'tag-ok',
      ledClass: 'led-ok',
    });
  } else {
    setAutostartBadge(wBadge, wLed, wStatus, {
      label: t('rules.autostart.status_off'),
      tagClass: 'tag-neutral',
      ledClass: 'led-idle',
    });
  }

  // Keep Webhook Keepalive pairing hint synchronized with web_autostart state
  renderWebhookPairingHint();

  // --- Underlying OS Task Details Drawer ---
  const osDesc = $('tasks-os-desc');
  if (osDesc) {
    const p = String(st.platform || '').toLowerCase();
    const descKey = p.startsWith('win')
      ? 'rules.tasks_desc_win'
      : p.startsWith('darwin')
        ? 'rules.tasks_desc_mac'
        : p.startsWith('linux')
          ? 'rules.tasks_desc_linux'
          : 'rules.tasks_desc_generic';
    osDesc.textContent = t(descKey);
  }

  const combinedTasks = tasks.map((tk) => ({ ...tk, _scope: 'guardian' }));
  if (webAuto.installed) {
    const alreadyPresent = combinedTasks.some((tk) => tk.name === webAuto.name);
    if (!alreadyPresent) {
      combinedTasks.push({
        name: webAuto.name,
        state: webAuto.status || (webAuto.enabled ? 'Ready' : 'Disabled'),
        status: webAuto.status || (webAuto.enabled ? 'Ready' : 'Disabled'),
        exists: true,
        last_run: webAuto.last_run || '',
        next_run: webAuto.next_run || '',
        provider: webAuto.provider || '',
        _scope: 'web',
      });
    }
  }

  const countBadge = $('tasks-details-count');
  if (countBadge) {
    const totalShown = combinedTasks.length;
    const readyShown = combinedTasks.filter(isTaskReadyEntry).length;
    countBadge.textContent = totalShown > 0 ? `${readyShown}/${totalShown}` : '0';
    countBadge.className = `tag mono ${
      totalShown > 0 && readyShown === totalShown
        ? 'tag-ok'
        : readyShown > 0
          ? 'tag-warn'
          : 'tag-neutral'
    }`;
  }

  const list = $('task-list');
  if (!list) return;
  clearEl(list);
  if (!combinedTasks.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-line mono';
    empty.textContent = t('rules.tasks_empty');
    list.appendChild(empty);
    return;
  }

  combinedTasks.forEach((tk) => {
    const row = document.createElement('div');
    row.className = 'task-item';

    const main = document.createElement('div');
    main.className = 'task-main';
    const titleRow = document.createElement('div');
    titleRow.className = 'task-name-row';
    const lbl = document.createElement('span');
    lbl.className = 'task-label mono';
    lbl.textContent = tk.name || 'deadman-task';
    titleRow.appendChild(lbl);

    const scopeTag = document.createElement('span');
    scopeTag.className = `tag mono ${tk._scope === 'web' ? 'tag-info' : 'tag-neutral'}`;
    scopeTag.textContent = t(
      tk._scope === 'web' ? 'rules.autostart.scope_web' : 'rules.autostart.scope_guardian'
    );
    titleRow.appendChild(scopeTag);
    main.appendChild(titleRow);

    const meta = document.createElement('div');
    meta.className = 'task-meta mono';
    const rawSt = String(tk.state || tk.status || 'unknown');
    const stLow = rawSt.toLowerCase();
    const badge = document.createElement('span');
    badge.className = `tag mono ${
      isTaskReadyEntry(tk)
        ? 'tag-ok'
        : stLow.includes('error')
          ? 'tag-danger'
          : 'tag-neutral'
    }`;
    badge.textContent = localizeTaskState(rawSt);
    meta.appendChild(badge);

    if (tk.last_run) {
      const lr = document.createElement('span');
      lr.textContent = t('task.last_run', { time: tk.last_run });
      meta.appendChild(lr);
    }
    if (tk.next_run) {
      const nr = document.createElement('span');
      nr.textContent = t('task.next_run', { time: tk.next_run });
      meta.appendChild(nr);
    }

    row.appendChild(main);
    row.appendChild(meta);
    list.appendChild(row);
  });
}

export function renderRules({ rebuildSegmented = false } = {}) {
  const st = store.getState();
  const d = st.draft;
  const flags = st.serverFlags;

  if (rebuildSegmented) {
    mountCloudIntervalSegmented();
    mountSmtpSecuritySegmented();
    mountProxyModeSegmented();
    renderProviderGrid();
    syncWebhookModalProviderFields();
    renderWebhookMentionChips();
    refreshPasswordToggles($('view-rules'));
    refreshPasswordToggles($('modal-webhook'));
    refreshPasswordToggles($('modal-im-target'));
  }

  // Server read-only credential badges
  setTag(
    $('badge-webhook-keepalive-token'),
    flags.has_webhook_keepalive_token ? t('common.configured') : t('common.not_configured'),
    flags.has_webhook_keepalive_token ? 'tag-ok' : 'tag-neutral'
  );
  setTag(
    $('crypto-passphrase-badge'),
    flags.has_archive_passphrase ? t('common.configured') : t('common.not_configured'),
    flags.has_archive_passphrase ? 'tag-ok' : 'tag-neutral'
  );
  setTag(
    $('email-configured-badge'),
    flags.has_smtp_password ? t('common.configured') : t('common.not_configured'),
    flags.has_smtp_password ? 'tag-ok' : 'tag-neutral'
  );

  // Profile
  syncInputIfNotFocused($('cfg-brand-name'), d.profile.brand_name);
  syncInputIfNotFocused($('cfg-bot-name'), d.profile.bot_name);

  // Liveness
  const setChk = (id, v) => {
    const el = $(id);
    if (el) el.checked = Boolean(v);
  };
  setChk('cfg-os-idle', d.activity.os_idle_enabled);
  setChk('cfg-astrbot-chat', d.activity.astrbot_chat_enabled);
  setDrawerOpen($('astrbot-chat-drawer'), d.activity.astrbot_chat_enabled);
  syncInputIfNotFocused($('cfg-astrbot-owner-ids'), (d.activity.astrbot_owner_ids || []).join(', '));
  setChk('cfg-webhook-keepalive', d.activity.webhook_keepalive_enabled);

  // Timing
  syncInputIfNotFocused($('cfg-backup-interval-days'), d.timing.backup_interval_days);
  document.querySelectorAll('#backup-interval-presets .preset-btn').forEach((btn) => {
    btn.classList.toggle('is-selected', Number(btn.dataset.days) === Number(d.timing.backup_interval_days));
  });
  syncInputIfNotFocused($('cfg-warning-hours'), d.timing.warning_hours);
  syncInputIfNotFocused($('cfg-trigger-hours'), d.timing.trigger_hours);
  const popupMins = Number(d.timing.popup_seconds || 300) / 60;
  syncInputIfNotFocused($('cfg-popup-minutes'), Number.isInteger(popupMins) ? popupMins : popupMins.toFixed(1));
  syncInputIfNotFocused($('cfg-cloud-grace-minutes'), d.timing.cloud_grace_minutes);

  const cHours = d.timing.cloud_check_interval_hours || 3;
  if (_ctx.cloudIntervalSeg) _ctx.cloudIntervalSeg.setValue(String(cHours), { silent: true });
  const mins = CLOUD_INTERVAL_MINUTES[cHours] || 240;
  const minsReadout = $('cloud-minutes-readout');
  if (minsReadout) {
    minsReadout.textContent = `${t('common.minutes_per_month', { mins })} ${t('common.free_quota_note')}`;
  }
  const wdInfo = $('cloud-watchdog-info');
  if (wdInfo) wdInfo.textContent = t('rules.watchdog_note', { days: d.timing.cloud_watchdog_days || 45 });

  // AEAD Encryption
  setChk('cfg-encryption-enabled', d.archive.encryption_enabled);
  setDrawerOpen($('crypto-passphrase-drawer'), d.archive.encryption_enabled);
  updatePassphraseStrengthUI();

  // Notifications
  setChk('cfg-astrbot-im-enabled', d.notifications.astrbot_im.enabled);
  setDrawerOpen($('im-config-drawer'), d.notifications.astrbot_im.enabled);
  syncInputIfNotFocused($('cfg-im-api-url'), d.notifications.astrbot_im.api_url);
  syncInputIfNotFocused($('cfg-im-target-umo'), d.notifications.astrbot_im.target_umo);

  setChk('cfg-desktop-notify', d.notifications.desktop.enabled);

  const mail = d.notifications.email;
  setChk('cfg-email-enabled', mail.enabled);
  setDrawerOpen($('email-config-drawer'), mail.enabled);
  syncInputIfNotFocused($('cfg-smtp-host'), mail.smtp_host);
  syncInputIfNotFocused($('cfg-smtp-port'), mail.smtp_port);
  syncInputIfNotFocused($('cfg-smtp-user'), mail.username);
  syncInputIfNotFocused($('cfg-smtp-from'), mail.from_addr);
  syncInputIfNotFocused($('cfg-email-to'), (mail.to_addrs || []).join(', '));
  if (_ctx.smtpSecuritySeg) _ctx.smtpSecuritySeg.setValue(mail.security || 'ssl', { silent: true });

  setChk('cfg-cloud-prewarning', d.notifications.cloud_prewarning_enabled);
  renderWebhookList('webhook');
  renderImTargetsList();
  renderWebhookList('contact');
  syncInputIfNotFocused($('cfg-post-release-emails'), (d.notifications.post_release_emails || []).join(', '));

  // Proxy
  const pMode = d.github.proxy_mode || 'system';
  if (_ctx.proxyModeSeg) _ctx.proxyModeSeg.setValue(pMode, { silent: true });
  const modeLabelKey = pMode === 'custom' ? 'rules.proxy_custom' : pMode === 'direct' ? 'rules.proxy_direct' : 'rules.proxy_system';
  setTag($('proxy-mode-badge'), t(modeLabelKey), pMode === 'direct' ? 'tag-neutral' : 'tag-ok');

  const customField = $('custom-proxy-field');
  const proxyUrlInp = $('cfg-github-proxy-url');
  if (customField) customField.classList.toggle('is-hidden', pMode !== 'custom');
  if (proxyUrlInp) {
    proxyUrlInp.disabled = pMode !== 'custom';
    syncInputIfNotFocused(proxyUrlInp, d.github.proxy_url);
  }

  const sysProxy = flags.detected_system_proxy || '';
  const sysLed = $('sys-proxy-led');
  const sysReadout = $('sys-proxy-readout');
  if (sysLed) sysLed.className = `led ${sysProxy ? 'led-ok' : 'led-idle'}`;
  if (sysReadout) {
    sysReadout.textContent = sysProxy ? t('rules.proxy_sys_detect', { val: sysProxy }) : t('rules.proxy_sys_none');
  }

  validateRulesUI();
  updateRailDirtyDots();
  renderTasks();
  if (_ctx.scopePicker && rebuildSegmented) _ctx.scopePicker.render({ forceRebuild: true });
  if (rebuildSegmented) {
    requestAnimationFrame(() => syncRulesRail({ instant: true }));
  }
}

export function initRules({ onRefresh, confirmDialog } = {}) {
  _ctx.onRefresh = onRefresh || null;
  _ctx.confirmDialog = confirmDialog || null;

  mountCloudIntervalSegmented();
  mountSmtpSecuritySegmented();
  mountProxyModeSegmented();
  setupJumpRail();

  // Mount unified Scope Picker in Rules mode
  _ctx.scopePicker = mountScopePicker($('rules-scope-mount'), {
    mode: 'rules',
    onJumpToCrypto: ({ enableEncryption }) => jumpToCrypto({ enableEncryption }),
  });

  // Wire password eye toggles
  wirePasswordToggle($('input-archive-passphrase'), $('btn-toggle-passphrase-eye'));
  wirePasswordToggle($('cfg-smtp-password'), $('btn-toggle-smtp-eye'));
  wirePasswordToggle($('wh-secret'), $('btn-toggle-wh-secret-eye'));

  // Form submission
  const form = $('config-form');
  if (form) form.addEventListener('submit', handleSaveRulesConfig);

  // Bind reactive draft mutations
  const onInput = (id, fn) => {
    const el = $(id);
    if (el) el.addEventListener('input', () => fn(el));
  };
  const onChange = (id, fn) => {
    const el = $(id);
    if (el) el.addEventListener('change', () => fn(el));
  };

  onInput('cfg-brand-name', (el) => store.setDraftPath('profile.brand_name', el.value));
  onInput('cfg-bot-name', (el) => store.setDraftPath('profile.bot_name', el.value));

  onChange('cfg-os-idle', (el) => store.setDraftPath('activity.os_idle_enabled', el.checked));
  onChange('cfg-astrbot-chat', (el) => store.setDraftPath('activity.astrbot_chat_enabled', el.checked));
  onInput('cfg-astrbot-owner-ids', (el) => store.setDraftPath('activity.astrbot_owner_ids', parseCsvList(el.value)));
  onChange('cfg-webhook-keepalive', (el) => store.setDraftPath('activity.webhook_keepalive_enabled', el.checked));

  const btnJumpWebAuto = $('btn-jump-web-autostart');
  if (btnJumpWebAuto) {
    btnJumpWebAuto.addEventListener('click', (ev) => {
      ev.preventDefault();
      jumpToWebAutostart();
    });
  }

  const copyKaBtn = $('btn-copy-keepalive-endpoint');
  if (copyKaBtn) {
    copyKaBtn.addEventListener('click', async (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      const endpoint = `${window.location.origin}/api/webhooks/keepalive`;
      const ok = await api.copyText(endpoint);
      flashCopyButton(copyKaBtn, ok);
      showToast(t(ok ? 'toast.copy_ok' : 'toast.copy_fail'), ok ? 'ok' : 'warn', 2200);
    });
  }

  const rulesView = $('view-rules');
  if (rulesView) {
    rulesView.addEventListener('click', (ev) => {
      if (ev.target instanceof Element && ev.target.closest('.term-help')) {
        ev.preventDefault();
        ev.stopPropagation();
      }
    });
  }

  onInput('cfg-backup-interval-days', (el) => store.setDraftPath('timing.backup_interval_days', Number(el.value)));
  document.querySelectorAll('#backup-interval-presets .preset-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.setDraftPath('timing.backup_interval_days', Number(btn.dataset.days) || 7);
    });
  });
  onInput('cfg-warning-hours', (el) => store.setDraftPath('timing.warning_hours', Number(el.value)));
  onInput('cfg-trigger-hours', (el) => store.setDraftPath('timing.trigger_hours', Number(el.value)));
  onInput('cfg-popup-minutes', (el) => store.setDraftPath('timing.popup_seconds', Math.round(Number(el.value) * 60)));
  onInput('cfg-cloud-grace-minutes', (el) => store.setDraftPath('timing.cloud_grace_minutes', Number(el.value)));

  onChange('cfg-encryption-enabled', (el) => store.setDraftPath('archive.encryption_enabled', el.checked));
  onInput('input-archive-passphrase', updatePassphraseStrengthUI);
  const btnSavePass = $('btn-save-passphrase');
  if (btnSavePass) btnSavePass.addEventListener('click', handleSavePassphrase);
  const btnClearPass = $('btn-clear-passphrase');
  if (btnClearPass) btnClearPass.addEventListener('click', handleClearPassphrase);

  onChange('cfg-astrbot-im-enabled', (el) => store.setDraftPath('notifications.astrbot_im.enabled', el.checked));
  onInput('cfg-im-api-url', (el) => store.setDraftPath('notifications.astrbot_im.api_url', el.value));
  onInput('cfg-im-target-umo', (el) => store.setDraftPath('notifications.astrbot_im.target_umo', el.value));
  onChange('cfg-desktop-notify', (el) => store.setDraftPath('notifications.desktop.enabled', el.checked));
  onChange('cfg-email-enabled', (el) => store.setDraftPath('notifications.email.enabled', el.checked));
  onInput('cfg-smtp-host', (el) => store.setDraftPath('notifications.email.smtp_host', el.value));
  onInput('cfg-smtp-port', (el) => store.setDraftPath('notifications.email.smtp_port', Number(el.value) || 465));
  onInput('cfg-smtp-user', (el) => store.setDraftPath('notifications.email.username', el.value));
  onInput('cfg-smtp-from', (el) => store.setDraftPath('notifications.email.from_addr', el.value));
  onInput('cfg-email-to', (el) => store.setDraftPath('notifications.email.to_addrs', parseCsvList(el.value)));
  onInput('cfg-smtp-password', (el) => store.setDraftPath('pendingSmtpPassword', el.value));
  onChange('cfg-cloud-prewarning', (el) => store.setDraftPath('notifications.cloud_prewarning_enabled', el.checked));
  onInput('cfg-post-release-emails', (el) => store.setDraftPath('notifications.post_release_emails', parseCsvList(el.value)));

  onInput('cfg-github-proxy-url', (el) => store.setDraftPath('github.proxy_url', el.value));
  const btnTestGh = $('btn-test-github');
  if (btnTestGh) btnTestGh.addEventListener('click', handleTestGithub);

  // Dual Autostart Switches & Underlying OS Task Details Drawer
  onChange('cfg-autostart-guardian', (el) => handleAutostartToggle('guardian', el.checked));
  onChange('cfg-autostart-web', (el) => handleAutostartToggle('web', el.checked));

  const btnRepair = $('btn-tasks-repair');
  if (btnRepair) btnRepair.addEventListener('click', () => handleAutostartToggle('guardian', true));
  const btnReinstall = $('btn-tasks-reinstall');
  if (btnReinstall) btnReinstall.addEventListener('click', () => handleAutostartToggle('guardian', true));

  bindDrawerToggle($('btn-toggle-tasks-details'), $('tasks-details-drawer'), {
    onChange(isOpen) {
      if (!isOpen) return;
      const secTasks = $('sec-tasks');
      const drawer = $('tasks-details-drawer');
      const scrollTarget = secTasks || drawer;
      if (!scrollTarget) return;
      setActiveRailSection('tasks', { instant: false });
      engageRailClickLock('tasks');
      let scrolled = false;
      const scrollInto = () => {
        if (scrolled) return;
        scrolled = true;
        engageRailClickLock('tasks');
        scrollTarget.scrollIntoView({ behavior: 'smooth', block: 'end' });
      };
      const onEnd = (ev) => {
        if (ev.target !== drawer) return;
        drawer.removeEventListener('transitionend', onEnd);
        scrollInto();
      };
      if (drawer) drawer.addEventListener('transitionend', onEnd);
      window.setTimeout(() => {
        if (drawer) drawer.removeEventListener('transitionend', onEnd);
        scrollInto();
      }, 220);
    },
  });

  // Post-Release IM Farewell Target Modal & Quick Actions
  initImTargetModal({
    onSave(targetObj, editIndex, tokenMeta) {
      const rawToken = typeof tokenMeta === 'string'
        ? tokenMeta
        : (tokenMeta && typeof tokenMeta.rawToken === 'string' ? tokenMeta.rawToken : '');
      const secretKey = (tokenMeta && typeof tokenMeta === 'object' && tokenMeta.tokenSecretKey)
        ? tokenMeta.tokenSecretKey
        : targetObj.token_secret_key;
      store.updateDraft((d) => {
        if (!Array.isArray(d.notifications.post_release_im_targets)) {
          d.notifications.post_release_im_targets = [];
        }
        if (rawToken && secretKey) {
          d.pendingSecrets[secretKey] = rawToken;
        }
        if (editIndex >= 0 && editIndex < d.notifications.post_release_im_targets.length) {
          d.notifications.post_release_im_targets[editIndex] = targetObj;
        } else {
          d.notifications.post_release_im_targets.push(targetObj);
        }
      });
      showToast(t('im_farewell.toast_saved_draft'), 'info', 2800);
    },
    onTest(targetObj, opts = {}) {
      return runSingleImTargetTest(targetObj, {
        btnEl: opts.btnEl || $('btn-im-modal-test'),
        resultBoxEl: opts.resultEl || opts.resultBoxEl || null,
        rawTokenOverride: opts.rawToken !== undefined ? opts.rawToken : opts.token,
      });
    },
  });

  const btnAddIm = $('btn-add-im-target');
  if (btnAddIm) btnAddIm.addEventListener('click', () => openImTargetModal(null, -1));
  const btnImAddCloud = $('btn-im-add-cloud-contact');
  if (btnImAddCloud) btnImAddCloud.addEventListener('click', () => openWebhookModal('contact', -1));

  // Webhooks & Contacts Modal
  const btnAddWh = $('btn-add-webhook');
  const btnAddCt = $('btn-add-contact');
  if (btnAddWh) btnAddWh.addEventListener('click', () => openWebhookModal('webhook', -1));
  if (btnAddCt) btnAddCt.addEventListener('click', () => openWebhookModal('contact', -1));

  const btnWhAddMention = $('btn-wh-add-mention');
  if (btnWhAddMention) btnWhAddMention.addEventListener('click', addWebhookMentionFromInput);
  const whMentionInp = $('wh-mention-users-input');
  if (whMentionInp) {
    whMentionInp.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        addWebhookMentionFromInput();
      }
    });
  }

  const closeWh = () => closeModal('modal-webhook');
  if ($('btn-close-webhook-modal')) $('btn-close-webhook-modal').addEventListener('click', closeWh);
  if ($('btn-webhook-modal-cancel')) $('btn-webhook-modal-cancel').addEventListener('click', closeWh);

  const btnWhTest = $('btn-webhook-modal-test');
  if (btnWhTest) {
    btnWhTest.addEventListener('click', () => {
      const { configObj, rawSecret } = buildWebhookFromModal();
      if (!configObj.url && !configObj.has_url && !configObj.url_secret_key) {
        showToast(t('err.empty_webhook_url'), 'warn');
        return;
      }
      runSingleWebhookTest(configObj, btnWhTest, $('wh-test-result'), rawSecret);
    });
  }

  const btnWhSave = $('btn-webhook-modal-save');
  if (btnWhSave) {
    btnWhSave.addEventListener('click', () => {
      const { configObj, rawSecret } = buildWebhookFromModal();
      if (!configObj.url && !configObj.has_url && !configObj.url_secret_key) {
        showToast(t('err.empty_webhook_url'), 'warn');
        return;
      }
      store.updateDraft((d) => {
        if (rawSecret && configObj.secret_key) {
          d.pendingSecrets[configObj.secret_key] = rawSecret;
        }
        const list = _ctx.whModalMode === 'contact' ? d.notifications.post_release_contacts : d.notifications.webhooks;
        if (_ctx.whEditIndex >= 0) list[_ctx.whEditIndex] = configObj;
        else list.push(configObj);
      });
      closeModal('modal-webhook');
    });
  }

  // Subscribe to store updates so Rules stays 100% reactive
  store.subscribe(() => {
    renderRules({ rebuildSegmented: false });
  }, ['bootstrap', 'draft', 'dirty']);

  // Instant pill sync when switching into #view-rules (no swoop from y=0!)
  store.subscribe((st) => {
    if (st.activeView === 'rules') {
      if (_ctx.scopePicker && typeof _ctx.scopePicker.syncIfVisible === 'function') {
        _ctx.scopePicker.syncIfVisible();
      }
      requestAnimationFrame(() => syncRulesRail({ instant: true }));
    }
  }, ['view']);
}
