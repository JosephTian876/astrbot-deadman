/**
 * AstrBot Deadman · Seal & Arm View + Arming / Unlock Modals
 *
 * - Engraved MESSAGE.md editor + live README plate preview + local/push save
 * - Fine-Grained PAT card w/ password eye toggle, 3-step guide & cloud secret sync
 * - 4-item Arm Readiness Checklist w/ 100% localized badges & quick-fix CTAs
 * - Arming Confirmation Modal w/ ONE clean factual Private Chat & Encryption
 *   status line (respecting user agency — ZERO naggy extra forced checkbox!)
 * - Post-Trigger Read-Only Unlock Modal
 * Pure DOM APIs (no raw HTML injection).
 */

import * as api from '../api.js';
import * as store from '../store.js';
import { classifyEndpointReachability } from '../store.js';
import { t, getLang } from '../i18n.js';
import { setDrawerOpen, bindDrawerToggle } from '../ui/drawer.js';
import { openModal, closeModal } from '../ui/modal.js';
import { showToast } from '../ui/toast.js';
import {
  clearEl,
  isFiniteNum,
  setSafeHref,
  formatLocalDateTime,
  setTag,
  setModeBadge,
  wirePasswordToggle,
  refreshPasswordToggles,
} from '../format.js';

const $ = (id) => document.getElementById(id);

const MOBILE_CHECKED_KEY = 'deadman_mobile_checked';

function formatSecretBackend(rawBackend) {
  const raw = String(rawBackend || '').trim();
  const norm = raw.toLowerCase();
  const candidates = [];
  if (norm) {
    candidates.push(norm);
    if (norm === 'env' || norm.startsWith('env_')) candidates.push('env_var');
    if (norm.includes('dpapi')) candidates.push('windows_dpapi');
    if (norm.includes('keychain')) candidates.push('macos_keychain');
    if (norm === 'keyring' || norm.includes('keyring')) candidates.push('linux_keyring');
    if (norm.includes('file')) candidates.push('file_fallback');
    if (norm.includes('demo')) candidates.push('demo_memory');
  }
  candidates.push('unknown');
  for (const suffix of candidates) {
    const key = `secret_backend.${suffix}`;
    const translated = t(key);
    if (translated && translated !== key) return translated;
  }
  return raw || t('common.unknown');
}

function formatRepoDetail(rawDetail) {
  const str = String(rawDetail || '').trim();
  if (!str) return '';
  const key = 'seal.secrets_scope_unavailable';
  const translated = t(key);
  const localizedScope = translated && translated !== key
    ? translated
    : (getLang() === 'en' ? 'Secrets API scope unavailable' : '无权读取云端 Secrets（缺少仓库管理权限）');
  return str.replace(/\bsecrets_scope_unavailable\b/g, localizedScope);
}

const _ctx = {
  onRefresh: null,
  confirmDialog: null,
  onSwitchView: null,
  onSetCoverOpen: null,
  onTriggerBackup: null,
  onJumpToProxy: null,
  onOpenWizard: null,
};

/* ==========================================================================
   MESSAGE.md Live Preview & Save
   ========================================================================== */

function syncMessagePreview() {
  const ta = $('message-textarea');
  const val = ta ? ta.value : '';
  const cnt = $('message-char-count');
  const quote = $('message-preview-quote');
  if (cnt) cnt.textContent = t('seal.msg_chars', { len: val.length });
  if (quote) quote.textContent = val.trim() || '--';

  const dirty = store.getState().messageDirty;
  const dirtyBadge = $('message-dirty-badge');
  const navDot = $('nav-seal-dirty');
  if (dirtyBadge) dirtyBadge.classList.toggle('is-hidden', !dirty);
  if (navDot) navDot.classList.toggle('is-hidden', !dirty);
}

async function handleSaveMessage(pushToRepo) {
  const ta = $('message-textarea');
  const text = ta ? ta.value : '';
  if (!text.trim()) return;

  const btnLocal = $('btn-save-msg-local');
  const btnPush = $('btn-save-msg-push');
  if (btnLocal) btnLocal.disabled = true;
  if (btnPush) btnPush.disabled = true;

  const res = await api.saveMessage(text, pushToRepo);
  if (btnLocal) btnLocal.disabled = false;
  if (btnPush) btnPush.disabled = false;

  if (res.ok) {
    store.markMessageSaved(text);
    syncMessagePreview();
    showToast(pushToRepo ? t('toast.msg_pushed') : t('toast.msg_saved'), 'ok');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(false, true);
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

/* ==========================================================================
   Fine-Grained PAT Card
   ========================================================================== */

export function jumpToPatCard() {
  if (typeof _ctx.onSwitchView === 'function') _ctx.onSwitchView('seal');
  setDrawerOpen($('pat-guide-drawer'), true, $('pat-guide-btn'));
  const card = $('pat-config-card');
  if (card) card.scrollIntoView({ behavior: 'smooth', block: 'center' });
  window.setTimeout(() => {
    const inp = $('input-github-pat');
    if (inp) inp.focus();
  }, 240);
}

async function handleSaveToken(ev) {
  if (ev) ev.preventDefault();
  const inp = $('input-github-pat');
  const token = inp ? inp.value.trim() : '';
  const hasExisting = Boolean(store.getState().serverFlags.has_github_pat);
  if (!token && !hasExisting) {
    showToast(t('err.empty_token'), 'warn');
    return;
  }

  const btn = $('btn-save-token');
  if (btn) btn.disabled = true;
  const res = await api.saveToken({
    token,
    sync_github_secret: Boolean($('chk-sync-github-secret')?.checked),
    sync_cloud_notify: Boolean($('chk-sync-cloud-notify')?.checked),
    sync_post_release: Boolean($('chk-sync-post-release')?.checked),
  });
  if (btn) btn.disabled = false;
  if (inp) inp.value = '';

  if (res.ok) {
    showToast((res.data && res.data.detail) || t('toast.token_saved'), 'ok');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(true, true);
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

/* ==========================================================================
   Arming, Disarming & Post-Trigger Unlock Modals
   ========================================================================== */

function buildPrivateChatArmStatus(cfg) {
  const arch = (cfg && cfg.archive) || {};
  const ab = arch.astrbot || {};
  const policy = ab.private_chat_policy || 'strip_all';
  const encrypted = Boolean(arch.encryption_enabled);
  const wlCount = Array.isArray(ab.private_whitelist) ? ab.private_whitelist.length : 0;

  if (policy === 'strip_all') {
    return { ok: true, tone: 'tag-ok', text: t('modal.arm_private_strip') };
  }
  if (policy === 'whitelist_only') {
    return encrypted
      ? { ok: true, tone: 'tag-ok', text: t('modal.arm_private_whitelist_enc', { n: wlCount }) }
      : { ok: false, tone: 'tag-warn', text: t('modal.arm_private_whitelist_plain', { n: wlCount }) };
  }
  return encrypted
    ? { ok: true, tone: 'tag-ok', text: t('modal.arm_private_keep_enc') }
    : { ok: false, tone: 'tag-warn', text: t('modal.arm_private_keep_plain') };
}

function evaluateArmSubmitState() {
  const b = store.getState().bootstrap;
  const repo = (b && b.repo) || {};
  const phrase = t('modal.arm_phrase');
  const inp = $('input-arm-confirm');
  const typed = inp ? inp.value.trim() : '';
  const phraseOk = typed.toLowerCase() === phrase.toLowerCase()
    || typed === '确认启用'
    || typed.toUpperCase() === 'CONFIRM ARM';

  const localOnly = Boolean($('chk-arm-local-only')?.checked);
  const needsCloudAck = Boolean(!b?.demo_mode && (!repo.reachable || !repo.has_cloud_release_secret));
  const ready = phraseOk && (!needsCloudAck || localOnly);

  const btn = $('btn-confirm-arm');
  if (btn) {
    btn.disabled = !ready;
    btn.classList.toggle('is-ready', ready);
  }

  const lockBar = $('arm-lock-reason');
  const lockTxt = $('arm-lock-reason-text');
  if (lockBar && lockTxt) {
    if (ready) {
      lockBar.classList.add('is-hidden');
    } else {
      lockBar.classList.remove('is-hidden');
      lockTxt.textContent = needsCloudAck && !localOnly
        ? t('modal.arm_local_only')
        : `${t('modal.arm_confirm_label')} ${phrase}`;
    }
  }
}

export function openArmModal() {
  const b = store.getState().bootstrap;
  if (!b) return;
  const repo = b.repo || {};
  const audit = b.audit || {};
  const cfg = b.config || {};

  const phraseCode = $('arm-phrase-code');
  const inp = $('input-arm-confirm');
  const chkLocal = $('chk-arm-local-only');
  if (phraseCode) phraseCode.textContent = t('modal.arm_phrase');
  if (inp) {
    inp.value = '';
    inp.placeholder = t('modal.arm_phrase');
  }
  if (chkLocal) chkLocal.checked = false;

  const list = $('modal-arm-checks');
  if (list) {
    clearEl(list);
    const privStatus = buildPrivateChatArmStatus(cfg);
    const items = [
      {
        label: t('seal.step1_title'),
        ok: Boolean(audit.available && audit.passed),
        tone: audit.available && audit.passed ? 'tag-ok' : 'tag-warn',
        tag: audit.available && audit.passed ? t('seal.badge.pass') : t('seal.badge.pending'),
      },
      {
        label: t('seal.step2_title'),
        ok: Boolean(repo.reachable && repo.is_private === true),
        tone: repo.reachable && repo.is_private === true ? 'tag-ok' : (repo.is_private === false ? 'tag-danger' : 'tag-warn'),
        tag: repo.reachable && repo.is_private === true
          ? t('seal.badge.private')
          : repo.is_private === false
            ? t('seal.badge.public')
            : t('seal.badge.unreachable'),
      },
      {
        label: t('seal.step3_title'),
        ok: Boolean(repo.has_cloud_release_secret),
        tone: repo.has_cloud_release_secret ? 'tag-ok' : 'tag-warn',
        tag: repo.has_cloud_release_secret ? t('seal.badge.synced') : t('seal.badge.missing'),
      },
      // Clean factual Private Chat & Encryption status line (ZERO naggy extra checkbox!)
      {
        label: t('modal.arm_private_label'),
        ok: privStatus.ok,
        tone: privStatus.tone,
        tag: privStatus.text,
      },
    ];

    items.forEach((it) => {
      const li = document.createElement('li');
      li.className = 'modal-check-item';
      const left = document.createElement('span');
      left.className = 'modal-check-left';
      const led = document.createElement('span');
      led.className = `led ${it.ok ? 'led-ok' : it.tone === 'tag-danger' ? 'led-danger' : 'led-warn'}`;
      led.setAttribute('aria-hidden', 'true');
      const txt = document.createElement('span');
      txt.textContent = it.label;
      left.appendChild(led);
      left.appendChild(txt);

      const tag = document.createElement('span');
      tag.className = `tag mono ${it.tone}`;
      tag.textContent = it.tag;
      li.appendChild(left);
      li.appendChild(tag);
      list.appendChild(li);
    });
  }

  const netUnreachable = Boolean(repo.slug && !repo.reachable && !b.demo_mode);
  const missingSecret = Boolean(!netUnreachable && !repo.has_cloud_release_secret && !b.demo_mode);

  const netErr = $('modal-arm-network-error');
  const netDet = $('modal-arm-network-detail');
  if (netErr) {
    netErr.classList.toggle('is-hidden', !netUnreachable);
    if (netUnreachable && netDet) netDet.textContent = repo.detail || t('seal.badge.unreachable');
  }
  const localBox = $('modal-local-only-box');
  if (localBox) localBox.classList.toggle('is-hidden', !(missingSecret || netUnreachable));

  evaluateArmSubmitState();
  openModal('modal-arm', {
    initialFocus: 'input-arm-confirm',
    onClose() {
      const st = store.getState().status || {};
      if (!st.armed && typeof _ctx.onSetCoverOpen === 'function') {
        _ctx.onSetCoverOpen(false);
      }
    },
  });
}

async function handleConfirmArm() {
  const confirmText = ($('input-arm-confirm')?.value || '').trim();
  const localOnlyOk = Boolean($('chk-arm-local-only')?.checked);
  const btn = $('btn-confirm-arm');
  if (btn) btn.disabled = true;

  const res = await api.armSystem({ confirmText, localOnlyOk });
  if (btn) btn.disabled = false;

  if (res.ok) {
    await closeModal('modal-arm', { force: true });
    if (typeof _ctx.onSetCoverOpen === 'function') _ctx.onSetCoverOpen(false);
    showToast(t('toast.armed_ok'), 'danger');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(true, true);
    return;
  }

  const remoteDetail = res.data && (res.data.remote_detail || res.data.detail);
  if (res.status === 502 || (res.data && res.data.error === 'remote_unreachable')) {
    const netErr = $('modal-arm-network-error');
    const netDet = $('modal-arm-network-detail');
    if (netErr && netDet) {
      netErr.classList.remove('is-hidden');
      netDet.textContent = remoteDetail || t('seal.badge.unreachable');
    }
    const localBox = $('modal-local-only-box');
    if (localBox) localBox.classList.remove('is-hidden');
    evaluateArmSubmitState();
  }
  showToast(remoteDetail || t('log.failed'), 'danger');
}

export async function requestDisarm() {
  const ok = _ctx.confirmDialog
    ? await _ctx.confirmDialog({
        title: t('confirm.disarm_title'),
        desc: t('confirm.disarm_desc'),
        danger: false,
      })
    : true;
  if (!ok) return;

  const res = await api.disarmSystem();
  if (res.ok) {
    if (typeof _ctx.onSetCoverOpen === 'function') _ctx.onSetCoverOpen(false);
    showToast(t('toast.disarmed_ok'), 'ok');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(false, true);
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

export function openUnlockModal() {
  const phrase = t('modal.unlock_phrase');
  const code = $('unlock-phrase-code');
  const inp = $('input-unlock-confirm');
  const btn = $('btn-confirm-unlock');
  if (code) code.textContent = phrase;
  if (inp) {
    inp.value = '';
    inp.placeholder = phrase;
  }
  if (btn) btn.disabled = true;
  openModal('modal-unlock', { initialFocus: 'input-unlock-confirm' });
}

async function handleConfirmUnlock() {
  const confirmText = ($('input-unlock-confirm')?.value || '').trim();
  const btn = $('btn-confirm-unlock');
  if (btn) btn.disabled = true;
  const res = await api.unlockTrigger(confirmText);
  if (btn) btn.disabled = false;
  if (res.ok) {
    await closeModal('modal-unlock', { force: true });
    showToast(t('toast.unlocked_ok'), 'ok');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(true, true);
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

function renderPostReleaseBreakdown() {
  const el = $('seal-post-release-breakdown');
  if (!el) return;
  const st = store.getState();
  const notif = st.draft?.notifications || {};
  const contacts = Array.isArray(notif.post_release_contacts) ? notif.post_release_contacts : [];
  const emails = Array.isArray(notif.post_release_emails) ? notif.post_release_emails : [];
  const imTargets = Array.isArray(notif.post_release_im_targets) ? notif.post_release_im_targets : [];
  const inheritedAstrbotUrl = String(notif.astrbot_im?.api_url || '').trim();
  const hasSmtpHost = Boolean(String(notif.email?.smtp_host || '').trim());

  let cloudCount = 0;
  let localOnlyCount = 0;

  contacts.forEach((c) => {
    if (!c || c.enabled === false) return;
    const rawUrl = String(c.url || '').trim();
    const hasConfiguredEndpoint = Boolean(rawUrl || c.url_secret_key || c.has_url || c.secret_key);
    if (!hasConfiguredEndpoint) return;
    if (/^https?:\/\//i.test(rawUrl) && classifyEndpointReachability(rawUrl) === 'local_only') {
      localOnlyCount += 1;
    } else {
      cloudCount += 1;
    }
  });

  if (hasSmtpHost) {
    cloudCount += emails.filter((addr) => String(addr || '').trim()).length;
  }

  imTargets.forEach((item) => {
    if (!item || item.enabled === false) return;
    const directUrl = String(item.endpoint_url || '').trim();
    const resolvedUrl = directUrl || (item.engine === 'onebot_v11' ? '' : inheritedAstrbotUrl);
    const reach = typeof classifyEndpointReachability === 'function'
      ? classifyEndpointReachability(resolvedUrl)
      : String(item.reachability || 'local_only');
    if (reach === 'public_https') {
      cloudCount += 1;
    } else {
      localOnlyCount += 1;
    }
  });

  if (cloudCount === 0 && localOnlyCount === 0 && !store.isDirty()) {
    const summary = st.bootstrap?.cloud_post_release_summary;
    if (summary && typeof summary === 'object') {
      cloudCount = Number(summary.cloud_syncable) || 0;
      localOnlyCount = Number(summary.local_only) || 0;
    }
  }

  if (cloudCount === 0 && localOnlyCount === 0) {
    el.textContent = t('seal.sync_breakdown_empty');
    el.classList.remove('is-hidden');
    return;
  }

  if (cloudCount > 0 && localOnlyCount > 0) {
    el.textContent = t('seal.sync_breakdown_both', { cloud: cloudCount, local: localOnlyCount });
  } else if (localOnlyCount > 0) {
    el.textContent = t('seal.sync_breakdown_local_only', { local: localOnlyCount });
  } else {
    el.textContent = t('seal.sync_breakdown_cloud_only', { cloud: cloudCount });
  }
  el.classList.remove('is-hidden');
}

/* ==========================================================================
   Main Seal View Renderer
   ========================================================================== */

export function renderSealView() {
  const st = store.getState();
  const b = st.bootstrap;
  if (!b) return;

  const profile = b.profile || {};
  const status = b.status || {};
  const repo = b.repo || {};
  const cfg = b.config || {};
  const audit = b.audit || {};
  const msg = st.message || {};

  const plateHeading = $('plate-brand-heading');
  const previewPath = $('preview-repo-path');
  const sourceTag = $('message-source-tag');
  if (plateHeading) plateHeading.textContent = `${(profile.brand_name || 'ASTRBOT DEADMAN').toUpperCase()} // ARCHIVE`;
  if (previewPath) previewPath.textContent = `${repo.slug || 'private-vault'} · README.md`;
  if (sourceTag) sourceTag.textContent = `MESSAGE.md (${msg.source || 'local'})`;

  const ta = $('message-textarea');
  if (ta && !st.messageDirty && document.activeElement !== ta) {
    ta.value = st.messageDraft || '';
  }
  syncMessagePreview();

  const step2Guide = $('pat-guide-step2');
  if (step2Guide) step2Guide.textContent = t('seal.pat_step2', { repo: repo.slug || '<owner>/<private-repo>' });

  // PAT status badges
  const hasLocalPat = Boolean(cfg.has_github_pat || (repo.github_auth_source && repo.github_auth_source !== 'none'));
  const backendLabel = formatSecretBackend(repo.github_auth_source);
  setTag(
    $('pat-store-badge'),
    hasLocalPat ? t('seal.pat_store_ok', { src: backendLabel }) : t('seal.pat_store_no'),
    hasLocalPat ? 'tag-ok' : 'tag-warn'
  );
  setTag(
    $('pat-secret-badge'),
    repo.has_cloud_release_secret ? t('seal.pat_secret_ok') : t('seal.pat_secret_no'),
    repo.has_cloud_release_secret ? 'tag-ok' : 'tag-warn'
  );

  const expBadge = $('pat-expiry-detail-badge');
  if (expBadge) {
    const pe = repo.pat_expiry;
    if (pe && pe.stage && pe.stage !== 'unknown') {
      expBadge.classList.remove('is-hidden');
      const days = isFiniteNum(pe.days_remaining) ? Math.max(0, Math.round(pe.days_remaining)) : null;
      const cls = pe.stage === 'ok' ? 'tag-ok' : (pe.stage === '30d' || pe.stage === '7d') ? 'tag-warn' : 'tag-danger';
      const txt = pe.stage === 'expired'
        ? t('top.pat_expired')
        : days !== null
          ? t('top.pat_ok', { days })
          : t('top.pat_critical');
      setTag(expBadge, txt, cls);
    } else {
      expBadge.classList.add('is-hidden');
    }
  }

  // 4-Item Arm Readiness Checklist (100% localized badges!)
  const auditOk = Boolean(audit.available && audit.passed);
  const gates = Array.isArray(audit.gates) ? audit.gates : [];
  const passedCount = gates.filter((g) => g.passed).length;
  if ($('step-1-led')) $('step-1-led').className = `led ${auditOk ? 'led-ok' : 'led-warn'}`;
  setTag(
    $('step-1-badge'),
    auditOk ? `${passedCount}/${gates.length || 7} ${t('seal.badge.pass')}` : t('archive.audit_none'),
    auditOk ? 'tag-ok' : 'tag-warn'
  );
  if ($('step-1-desc')) {
    $('step-1-desc').textContent = auditOk
      ? `${t('audit.pass_title')} (${formatLocalDateTime(audit.created_at_utc, true)})`
      : t('audit.wait_sub');
  }
  const btnStep1 = $('btn-step1-action');
  if (btnStep1) {
    if (audit.available) {
      btnStep1.textContent = t('seal.step1_btn');
      btnStep1.setAttribute('data-goto', 'audit');
      btnStep1.classList.remove('hw-btn-primary');
    } else {
      btnStep1.textContent = t('seal.step1_btn_build');
      btnStep1.removeAttribute('data-goto');
      btnStep1.classList.add('hw-btn-primary');
    }
  }

  const repoOk = Boolean(repo.reachable && repo.is_private === true);
  if ($('step-2-led')) $('step-2-led').className = `led ${repoOk ? 'led-ok' : repo.is_private === false ? 'led-danger' : 'led-warn'}`;
  setTag(
    $('step-2-badge'),
    repoOk ? t('seal.badge.private') : repo.is_private === false ? t('seal.badge.public') : t('seal.badge.unreachable'),
    repoOk ? 'tag-ok' : repo.is_private === false ? 'tag-danger' : 'tag-warn'
  );
  if ($('step-2-desc')) {
    const detailTxt = formatRepoDetail(repo.detail);
    $('step-2-desc').textContent = repo.slug
      ? `${repo.slug}${detailTxt ? ` (${detailTxt})` : ''}`
      : t('err.empty_repo');
  }
  const btnStep2Fix = $('btn-step2-fix');
  if (btnStep2Fix) btnStep2Fix.classList.toggle('is-hidden', repoOk);

  const secretOk = Boolean(hasLocalPat && repo.has_cloud_release_secret);
  if ($('step-3-led')) $('step-3-led').className = `led ${secretOk ? 'led-ok' : 'led-warn'}`;
  setTag($('step-3-badge'), secretOk ? t('seal.badge.ready') : t('seal.badge.incomplete'), secretOk ? 'tag-ok' : 'tag-warn');
  if ($('step-3-desc')) {
    $('step-3-desc').textContent = secretOk
      ? `${t('seal.pat_store_ok', { src: backendLabel })} · ${t('seal.pat_secret_ok')}`
      : (hasLocalPat ? t('seal.pat_secret_no') : t('seal.pat_store_no'));
  }
  const btnStep3Fix = $('btn-step3-fix');
  if (btnStep3Fix) btnStep3Fix.classList.toggle('is-hidden', secretOk);

  let mobileChecked = false;
  try {
    mobileChecked = window.localStorage.getItem(MOBILE_CHECKED_KEY) === '1';
  } catch (_err) {
    mobileChecked = false;
  }
  const chkMob = $('chk-mobile-ready');
  if (chkMob) chkMob.checked = mobileChecked;
  if ($('step-4-led')) $('step-4-led').className = `led ${mobileChecked ? 'led-ok' : 'led-idle'}`;
  setTag($('step-4-badge'), mobileChecked ? t('seal.badge.done') : t('seal.badge.todo'), mobileChecked ? 'tag-ok' : 'tag-neutral');
  setSafeHref($('link-step4-actions'), repo.slug ? `https://github.com/${repo.slug}/actions` : '');

  // Arming Footer Bar
  const armed = Boolean(status.armed);
  const locked = Boolean(status.trigger_locked);
  setModeBadge(
    $('seal-arm-badge'),
    locked ? t('top.mode_locked') : armed ? t('top.mode_armed') : t('top.mode_drill'),
    locked || armed ? 'badge-armed' : 'badge-ok'
  );
  if ($('arm-footer')) $('arm-footer').classList.toggle('is-armed', armed);
  if ($('arm-footer-title')) $('arm-footer-title').textContent = armed ? t('seal.footer_armed_title') : t('seal.footer_safe_title');
  if ($('arm-footer-desc')) $('arm-footer-desc').textContent = armed ? t('seal.footer_armed_desc') : t('seal.footer_safe_desc');

  const btnArm = $('btn-open-arm-modal');
  const btnDisarm = $('btn-disarm');
  if (btnArm) {
    btnArm.classList.toggle('is-hidden', armed);
    btnArm.disabled = locked;
  }
  if (btnDisarm) {
    btnDisarm.classList.toggle('is-hidden', !armed);
    btnDisarm.disabled = locked;
  }

  renderPostReleaseBreakdown();
  refreshPasswordToggles($('view-seal'));
}

export function initSeal(callbacks = {}) {
  _ctx.onRefresh = callbacks.onRefresh || null;
  _ctx.confirmDialog = callbacks.confirmDialog || null;
  _ctx.onSwitchView = callbacks.onSwitchView || null;
  _ctx.onSetCoverOpen = callbacks.onSetCoverOpen || null;
  _ctx.onTriggerBackup = callbacks.onTriggerBackup || null;
  _ctx.onJumpToProxy = callbacks.onJumpToProxy || null;
  _ctx.onOpenWizard = callbacks.onOpenWizard || null;

  wirePasswordToggle($('input-github-pat'), $('btn-toggle-pat-eye'));
  setDrawerOpen($('pat-guide-drawer'), false, $('pat-guide-btn'));
  bindDrawerToggle($('pat-guide-btn'), $('pat-guide-drawer'));

  const ta = $('message-textarea');
  if (ta) {
    ta.addEventListener('input', () => {
      store.setMessageDraft(ta.value);
      syncMessagePreview();
    });
  }

  const bind = (id, fn) => {
    const el = $(id);
    if (el) el.addEventListener('click', fn);
  };

  bind('btn-save-msg-local', () => handleSaveMessage(false));
  bind('btn-save-msg-push', () => handleSaveMessage(true));

  const tokenForm = $('token-form');
  if (tokenForm) tokenForm.addEventListener('submit', handleSaveToken);

  const chkMob = $('chk-mobile-ready');
  if (chkMob) {
    chkMob.addEventListener('change', () => {
      try {
        window.localStorage.setItem(MOBILE_CHECKED_KEY, chkMob.checked ? '1' : '0');
      } catch (_err) {
        // ignore
      }
      renderSealView();
    });
  }

  bind('btn-step1-action', () => {
    const audit = store.getState().bootstrap?.audit || {};
    if (audit.available) {
      if (typeof _ctx.onSwitchView === 'function') _ctx.onSwitchView('audit');
    } else if (typeof _ctx.onTriggerBackup === 'function') {
      _ctx.onTriggerBackup();
    } else if (typeof _ctx.onSwitchView === 'function') {
      _ctx.onSwitchView('overview');
    }
  });
  bind('btn-step2-fix', () => {
    const slug = (store.getState().repo?.slug || '').trim();
    if (!slug && typeof _ctx.onOpenWizard === 'function') {
      _ctx.onOpenWizard(2);
    } else if (typeof _ctx.onJumpToProxy === 'function') {
      _ctx.onJumpToProxy();
    }
  });
  bind('btn-step3-fix', jumpToPatCard);
  bind('btn-open-arm-modal', openArmModal);
  bind('btn-disarm', requestDisarm);

  // Arm Modal bindings
  bind('btn-close-arm-modal', () => closeModal('modal-arm'));
  bind('btn-cancel-arm', () => closeModal('modal-arm'));
  bind('btn-goto-pat-config', async () => {
    await closeModal('modal-arm', { force: true });
    jumpToPatCard();
  });
  const armInp = $('input-arm-confirm');
  if (armInp) armInp.addEventListener('input', evaluateArmSubmitState);
  const chkLocal = $('chk-arm-local-only');
  if (chkLocal) chkLocal.addEventListener('change', evaluateArmSubmitState);
  bind('btn-confirm-arm', handleConfirmArm);

  // Unlock Modal bindings
  bind('btn-close-unlock-modal', () => closeModal('modal-unlock'));
  bind('btn-cancel-unlock', () => closeModal('modal-unlock'));
  const unlockInp = $('input-unlock-confirm');
  if (unlockInp) {
    unlockInp.addEventListener('input', () => {
      const v = unlockInp.value.trim();
      const ok = v === '确认解除锁定' || v.toUpperCase() === 'UNLOCK';
      const btn = $('btn-confirm-unlock');
      if (btn) btn.disabled = !ok;
    });
  }
  bind('btn-confirm-unlock', handleConfirmUnlock);

  // Keep Seal post-release breakdown reactive to Rules draft edits
  store.subscribe(() => {
    renderPostReleaseBreakdown();
  }, ['draft', 'bootstrap']);
}
