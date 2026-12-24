/**
 * AstrBot Deadman · Overview Cockpit View
 *
 * Live 1s countdown clock w/ breathing colons & semantic ambient glow,
 * pixel-exact vernier lifeline ruler, enhanced 3D polycarbonate safety cover,
 * archive snapshot bay, and silky 0fr->1fr SSE terminal w/ 4-stage pipeline pills.
 * Pure DOM APIs (no raw HTML injection).
 */

import * as api from '../api.js';
import * as store from '../store.js';
import { t, getLang } from '../i18n.js';
import { mountIcon } from '../icons.js';
import { setDrawerOpen } from '../ui/drawer.js';
import { hideTooltip, setTooltip } from '../ui/tooltip.js';
import { showToast } from '../ui/toast.js';
import {
  clearEl,
  clamp,
  isFiniteNum,
  setSafeHref,
  formatBytes,
  formatClock,
  formatLocalDateTime,
  formatBigHMSParts,
  formatCompactCountdown,
  formatIdleCompact,
  formatPopupShort,
  mapAliveSource,
  setTag,
  flashCopyButton,
} from '../format.js';

const $ = (id) => document.getElementById(id);

const PIPELINE_STAGES = ['scan', 'pack', 'audit', 'upload'];

const _ctx = {
  onRefresh: null,
  onOpenArmModal: null,
  onRequestDisarm: null,
  onSwitchView: null,
  logStatus: 'idle',
  currentJobId: null,
  jobStream: null,
  jobRunning: false,
  jobTargetLog: 'main',
  onWizardJobDone: null,
  lastStatusMsg: '',
  rulerGeometryKey: '',
  rulerContainerWidth: 0,
  rulerResizeObserver: null,
  heartbeatTimer: null,
};

function inferPipelineStage(stageRaw, msgRaw) {
  const s = `${String(stageRaw || '')} ${String(msgRaw || '')}`.toLowerCase();
  if (s.includes('upload') || s.includes('release') || s.includes('github') || s.includes('sync') || s.includes('push') || s.includes('上传')) {
    return 'upload';
  }
  if (s.includes('audit') || s.includes('gate') || s.includes('verify') || s.includes('核验') || s.includes('审计')) {
    return 'audit';
  }
  if (s.includes('pack') || s.includes('scrub') || s.includes('zip') || s.includes('encrypt') || s.includes('build') || s.includes('脱敏') || s.includes('打包')) {
    return 'pack';
  }
  if (s.includes('scan') || s.includes('discover') || s.includes('init') || s.includes('start') || s.includes('扫描') || s.includes('发现')) {
    return 'scan';
  }
  return null;
}

/**
 * Update a 4-stage pipeline pill strip (`#log-pipeline` or `#wiz-pipeline`).
 * @param {HTMLElement | null} pipelineEl
 * @param {'reset' | 'scan' | 'pack' | 'audit' | 'upload' | 'done' | 'failed'} stage
 * @param {string | null} [failedStage]
 */
export function updatePipelineStage(pipelineEl, stage, failedStage = null) {
  if (!pipelineEl) return;
  const steps = Array.from(pipelineEl.querySelectorAll('.pipeline-step'));
  if (stage === 'reset') {
    steps.forEach((el) => el.classList.remove('is-active', 'is-done', 'is-failed'));
    return;
  }
  if (stage === 'done') {
    steps.forEach((el) => {
      el.classList.remove('is-active', 'is-failed');
      el.classList.add('is-done');
    });
    return;
  }
  if (stage === 'failed') {
    const failIdx = failedStage ? PIPELINE_STAGES.indexOf(failedStage) : -1;
    steps.forEach((el, idx) => {
      el.classList.remove('is-active');
      if (failIdx >= 0 && idx < failIdx) {
        el.classList.add('is-done');
        el.classList.remove('is-failed');
      } else if (failIdx >= 0 && idx === failIdx) {
        el.classList.remove('is-done');
        el.classList.add('is-failed');
      } else if (failIdx < 0 && el.classList.contains('is-active')) {
        el.classList.add('is-failed');
      }
    });
    return;
  }
  const activeIdx = PIPELINE_STAGES.indexOf(stage);
  if (activeIdx < 0) return;
  steps.forEach((el, idx) => {
    el.classList.remove('is-failed');
    el.classList.toggle('is-done', idx < activeIdx);
    el.classList.toggle('is-active', idx === activeIdx);
  });
}

export function renderLogStatusBadge() {
  const badge = $('log-status-badge');
  if (!badge) return;
  const map = {
    idle: { key: 'log.idle', cls: 'tag-neutral' },
    running: { key: 'log.running', cls: 'tag-warn' },
    done: { key: 'log.done', cls: 'tag-ok' },
    failed: { key: 'log.failed', cls: 'tag-danger' },
  };
  const entry = map[_ctx.logStatus] || map.idle;
  setTag(badge, t(entry.key), entry.cls);
}

function setLogStatus(status) {
  _ctx.logStatus = ['idle', 'running', 'done', 'failed'].includes(status) ? status : 'idle';
  renderLogStatusBadge();
}

export function setLogDrawerOpen(open) {
  setDrawerOpen($('log-body'), open, $('btn-toggle-log'));
}

export function setStatusLine(msg) {
  _ctx.lastStatusMsg = msg || '';
  const el = $('status-line');
  if (!el) return;
  el.textContent = `${formatClock(new Date())} · ${msg}`;
}

export function setCoverOpen(open) {
  hideTooltip();
  store.setCoverOpen(Boolean(open));
  const isOpen = store.getState().coverOpen;
  const cover = $('safety-cover');
  const closeBtn = $('btn-close-cover');
  if (cover) {
    cover.classList.toggle('is-open', isOpen);
    cover.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
  }
  if (closeBtn) {
    closeBtn.classList.toggle('is-hidden', !isOpen);
  }
}

function appendTerminalLine(container, message, level = '') {
  if (!container) return;
  const emptyNode = container.querySelector('.log-empty');
  if (emptyNode) emptyNode.remove();
  const line = document.createElement('div');
  line.className = `log-line${level ? ` is-${level}` : ''}`;
  line.textContent = `[${formatClock(new Date())}] ${message}`;
  container.appendChild(line);
  container.scrollTop = container.scrollHeight;
}

function closeJobStream() {
  if (_ctx.jobStream) {
    _ctx.jobStream.close();
    _ctx.jobStream = null;
  }
  _ctx.jobRunning = false;
  _ctx.currentJobId = null;
}

export function isJobRunning() {
  return _ctx.jobRunning;
}

export function getCurrentJobId() {
  return _ctx.currentJobId;
}

/**
 * Attach to an active SSE background backup-sync job.
 * Updates both the main terminal drawer and (when `target === 'wizard'`) Wizard Step 3!
 */
export function attachJobStream(jobId, target = 'main', handlers = {}) {
  closeJobStream();
  _ctx.currentJobId = jobId;
  _ctx.jobRunning = true;
  _ctx.jobTargetLog = target;

  const mainTerm = $('log-output');
  const wizTerm = $('wiz-log-output');
  const mainPipe = $('log-pipeline');
  const wizPipe = $('wiz-pipeline');
  const primaryTerm = target === 'wizard' ? wizTerm : mainTerm;

  let activeStage = 'scan';
  if (target === 'main') {
    setLogDrawerOpen(true);
    setLogStatus('running');
    const jobEl = $('log-job-id');
    if (jobEl) jobEl.textContent = jobId;
    updatePipelineStage(mainPipe, 'scan');
  } else {
    updatePipelineStage(wizPipe, 'scan');
    updatePipelineStage(mainPipe, 'scan');
    if (typeof handlers.onStart === 'function') handlers.onStart();
  }

  const syncButtonsDisabled = (dis) => {
    ['btn-backup-sync', 'wiz-btn-dryrun', 'btn-rerun-audit'].forEach((id) => {
      const btn = $(id);
      if (!btn) return;
      btn.disabled = dis;
      btn.classList.toggle('is-loading', dis);
    });
  };
  syncButtonsDisabled(true);

  const handleLogLine = (d) => {
    const stageStr = d && d.stage ? `[${d.stage}] ` : '';
    const text = (d && (d.message || d.raw)) || JSON.stringify(d || {});
    const inferred = inferPipelineStage(d && d.stage, text);
    if (inferred) {
      activeStage = inferred;
      updatePipelineStage(mainPipe, activeStage);
      if (target === 'wizard') updatePipelineStage(wizPipe, activeStage);
    }
    appendTerminalLine(primaryTerm, `${stageStr}${text}`);
    if (target === 'wizard' && mainTerm) {
      appendTerminalLine(mainTerm, `${stageStr}${text}`);
    }
  };

  let settled = false;

  _ctx.jobStream = api.openJobStream(jobId, {
    onLog: handleLogLine,
    onProgress: handleLogLine,
    async onDone(payload) {
      if (settled) return;
      settled = true;
      closeJobStream();
      const ok = Boolean(payload === true || (payload && typeof payload === 'object' && payload.ok));
      const detail = (payload && typeof payload === 'object' && payload.result && payload.result.detail)
        || (payload && typeof payload === 'object' && payload.error)
        || (ok ? t('log.done') : t('log.failed'));

      appendTerminalLine(primaryTerm, detail, ok ? 'ok' : 'error');
      if (target === 'wizard' && mainTerm) {
        appendTerminalLine(mainTerm, detail, ok ? 'ok' : 'error');
      }

      if (target === 'main') {
        setLogStatus(ok ? 'done' : 'failed');
        updatePipelineStage(mainPipe, ok ? 'done' : 'failed', activeStage);
      } else {
        updatePipelineStage(wizPipe, ok ? 'done' : 'failed', activeStage);
        updatePipelineStage(mainPipe, ok ? 'done' : 'failed', activeStage);
      }
      syncButtonsDisabled(false);

      if (typeof _ctx.onRefresh === 'function') {
        await _ctx.onRefresh(true, true);
      }
      if (typeof handlers.onDone === 'function') {
        handlers.onDone(ok, payload);
      }
      showToast(detail, ok ? 'ok' : 'danger');
    },
    onError() {
      if (settled || !_ctx.jobRunning) return;
      settled = true;
      closeJobStream();
      setLogStatus('idle');
      if (target === 'wizard') {
        updatePipelineStage(wizPipe, 'failed', activeStage);
        updatePipelineStage(mainPipe, 'failed', activeStage);
      } else {
        updatePipelineStage(mainPipe, 'failed', activeStage);
      }
      syncButtonsDisabled(false);
      if (typeof handlers.onDone === 'function') {
        handlers.onDone(false, { ok: false, error: 'sse_disconnected' });
      }
      if (typeof _ctx.onRefresh === 'function') {
        _ctx.onRefresh(true, true);
      }
    },
  });
}

export async function triggerBackupSync(target = 'main', handlers = {}) {
  if (_ctx.jobRunning) return;
  const wizTerm = $('wiz-log-output');
  if (target === 'wizard' && wizTerm) clearEl(wizTerm);

  const syncIds = ['btn-backup-sync', 'wiz-btn-dryrun', 'btn-rerun-audit'];
  const setBusy = (busy) => {
    syncIds.forEach((id) => {
      const el = $(id);
      if (!el) return;
      el.disabled = busy;
      el.classList.toggle('is-loading', busy);
    });
  };
  setBusy(true);

  const res = await api.postAction('backup-sync', { force: true });
  if (res.ok && res.data && res.data.job_id) {
    attachJobStream(res.data.job_id, target, handlers);
    return;
  }
  if (res.status === 409 && res.data && res.data.active_job && res.data.active_job.job_id) {
    attachJobStream(res.data.active_job.job_id, target, handlers);
    return;
  }
  setBusy(false);
  showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
}

/* ==========================================================================
   Action Handlers
   ========================================================================== */

async function handleKeepalive() {
  const btn = $('btn-keepalive');
  if (btn) btn.disabled = true;
  const res = await api.postAction('keepalive', {});
  if (btn) btn.disabled = false;
  if (res.ok) {
    const well = $('clock-well');
    if (_ctx.heartbeatTimer !== null) {
      window.clearTimeout(_ctx.heartbeatTimer);
      _ctx.heartbeatTimer = null;
    }
    if (well) {
      well.classList.remove('is-heartbeat');
      void well.offsetWidth;
      well.classList.add('is-heartbeat');
    }
    if (btn) {
      btn.classList.remove('is-resetting');
      void btn.offsetWidth;
      btn.classList.add('is-resetting');
    }
    _ctx.heartbeatTimer = window.setTimeout(() => {
      _ctx.heartbeatTimer = null;
      if (well) well.classList.remove('is-heartbeat');
      if (btn) btn.classList.remove('is-resetting');
    }, 720);
    showToast(t('toast.keepalive_ok'), 'ok');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(false, true);
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

export async function handlePauseResume(forcePause) {
  const st = store.getState().status || {};
  const currentlyPaused = Boolean(st.paused);
  const nextPaused = typeof forcePause === 'boolean' ? forcePause : !currentlyPaused;
  const res = await api.postAction(nextPaused ? 'pause' : 'resume', {});
  if (res.ok) {
    showToast(nextPaused ? t('toast.paused_ok') : t('toast.resumed_ok'), nextPaused ? 'warn' : 'ok');
    if (typeof _ctx.onRefresh === 'function') await _ctx.onRefresh(false, true);
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

export async function handlePreviewPopup() {
  const res = await api.postAction('preview-popup', { seconds: 15 });
  if (res.ok) {
    showToast((res.data && res.data.detail) || t('toast.popup_ok'), 'ok');
  } else {
    showToast((res.data && res.data.detail) || t('log.failed'), 'danger');
  }
}

export async function handleTestNotify() {
  const btns = [$('btn-test-notify'), $('wiz-btn-test-notify')].filter(Boolean);
  btns.forEach((b) => {
    b.disabled = true;
    b.classList.add('is-loading');
  });
  let res;
  try {
    res = await api.postAction('test-notify', {});
  } finally {
    btns.forEach((b) => {
      b.disabled = false;
      b.classList.remove('is-loading');
    });
  }
  if (res && res.ok) {
    showToast((res.data && res.data.detail) || t('toast.notify_ok'), 'ok');
  } else {
    showToast((res && res.data && res.data.detail) || t('log.failed'), 'warn');
  }
}

/* ==========================================================================
   Rendering: Overview, Interlock, Archive Bay & 1-Second Clock Tick
   ========================================================================== */

function renderLivenessSignals(signals, actCfg) {
  const bar = $('liveness-signals-bar');
  if (!bar) return;
  clearEl(bar);

  const findSig = (needle) => signals.find((s) => String(s.source || '').toLowerCase().includes(needle));
  const osSig = findSig('os_idle') || findSig('win32') || findSig('darwin') || findSig('linux');
  const chatSig = findSig('astrbot') || findSig('chat');
  const manualSig = findSig('manual') || findSig('keepalive');

  const pills = [
    { label: t('overview.signal_os'), enabled: actCfg.os_idle_enabled !== false, sig: osSig },
    { label: t('overview.signal_chat'), enabled: Boolean(actCfg.astrbot_chat_enabled), sig: chatSig },
    { label: t('overview.signal_mobile'), enabled: true, sig: manualSig },
    { label: t('overview.signal_webhook'), enabled: Boolean(actCfg.webhook_keepalive_enabled), sig: findSig('webhook') },
  ];

  pills.forEach((p) => {
    const chip = document.createElement('span');
    const led = document.createElement('span');
    led.setAttribute('aria-hidden', 'true');
    let meta = '';
    if (!p.enabled) {
      chip.className = 'signal-pill mono';
      led.className = 'led led-idle';
      meta = t('overview.signal_off');
    } else if (p.sig && p.sig.healthy === false) {
      chip.className = 'signal-pill is-warn mono';
      led.className = 'led led-warn';
      meta = t('overview.signal_unhealthy');
    } else {
      chip.className = 'signal-pill is-active mono';
      led.className = 'led led-ok';
      if (p.sig && isFiniteNum(p.sig.idle_seconds)) {
        meta = t('overview.signal_idle_s', { idle: formatIdleCompact(p.sig.idle_seconds) });
      } else {
        meta = t('overview.signal_healthy');
      }
    }
    const lbl = document.createElement('span');
    lbl.textContent = `${p.label} · ${meta}`;
    chip.appendChild(led);
    chip.appendChild(lbl);
    bar.appendChild(chip);
  });
}

const SVG_NS = 'http://www.w3.org/2000/svg';
const CLEAN_HOUR_STEPS = [1, 2, 3, 4, 6, 8, 10, 12, 24, 48, 72, 96, 120, 168, 240, 360];

function isCleanDivisor(total, step) {
  if (!step || step <= 0) return false;
  const rem = total % step;
  return rem < 1e-6 || Math.abs(rem - step) < 1e-6;
}

function chooseVernierSteps(warnH, trigH) {
  let best = 12;
  let bestScore = -Infinity;
  for (const step of CLEAN_HOUR_STEPS) {
    const divs = trigH / step;
    if (divs < 2.5 || divs > 12) continue;
    let score = 0;
    const divTrig = isCleanDivisor(trigH, step);
    const divWarn = isCleanDivisor(warnH, step);
    if (divTrig && divWarn) score += 100;
    else if (divTrig) score += 55;
    else if (divWarn) score += 20;
    // Prefer 4..8 major divisions (Swiss watch bezel rhythm)
    score -= Math.abs(divs - 6) * 6;
    if (score > bestScore) {
      bestScore = score;
      best = step;
    }
  }
  const majorDivs = trigH / best;
  const minorPerMajor = majorDivs <= 6.5 ? 4 : majorDivs <= 9.5 ? 3 : 2;
  return { majorStepH: best, minorStepH: best / minorPerMajor };
}

function computeLifelineGeometry(warnH, trigH, popupSec, graceMin) {
  const naturalGraceH = Math.max(popupSec / 3600, graceMin / 60);
  const naturalTailPct = (naturalGraceH / (trigH + naturalGraceH)) * 100;
  // Reserve a generous 14%-22% visual grace tail so trigger label sits dead-center over its coral pin
  const tailPct = clamp(naturalTailPct, 14, 22);
  const mainSpanPct = 100 - tailPct;
  const trigPct = mainSpanPct;
  const warnPct = clamp((warnH / trigH) * mainSpanPct, 8, mainSpanPct - 6);
  return {
    tailPct,
    mainSpanPct,
    warnPct,
    trigPct,
    graceH: Math.max(naturalGraceH, 1 / 12),
  };
}

function renderLifelineScaleSvg(warnH, trigH, warnPct, trigPct, widthOverride = 0) {
  const svg = $('lifeline-scale-svg');
  if (!svg) return;
  const trackEl = $('lifeline-track');
  const rawWidth = widthOverride > 0
    ? widthOverride
    : (svg.clientWidth || (trackEl && trackEl.clientWidth) || 600);
  const width = Math.max(240, Math.round(rawWidth));
  const height = 12;
  const cacheKey = `${width}|${warnH}|${trigH}|${warnPct.toFixed(2)}|${trigPct.toFixed(2)}`;
  if (svg.dataset.scaleKey === cacheKey) return;
  svg.dataset.scaleKey = cacheKey;

  clearEl(svg);
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

  const pctToX = (pct) => {
    if (pct <= 0) return 0;
    if (pct >= 100) return width;
    return clamp((pct / 100) * width, 0, width);
  };

  const addTick = (x, y2, cls, kind) => {
    const line = document.createElementNS(SVG_NS, 'line');
    line.setAttribute('x1', String(x));
    line.setAttribute('x2', String(x));
    line.setAttribute('y1', '0');
    line.setAttribute('y2', String(y2));
    line.setAttribute('class', cls);
    if (kind) line.setAttribute('data-kind', kind);
    svg.appendChild(line);
  };

  const milestoneXs = [pctToX(0), pctToX(warnPct), pctToX(trigPct), pctToX(100)];
  const minClearPx = Math.max(3.5, width * 0.0075);
  const nearMilestone = (x) => milestoneXs.some((mx) => Math.abs(x - mx) < minClearPx);

  const { majorStepH, minorStepH } = chooseVernierSteps(warnH, trigH);
  const majorXs = [];

  // Regular major ticks across 0..trigH (excluding endpoints & milestones)
  for (let h = majorStepH; h < trigH - 1e-6; h += majorStepH) {
    const pct = (h / trigH) * trigPct;
    const x = pctToX(pct);
    if (nearMilestone(x)) continue;
    majorXs.push(x);
    addTick(x, 8.5, 'lifeline-tick lifeline-tick-major', 'major');
  }

  // Minor vernier ticks across 0..trigH
  const nearMajor = (x) => majorXs.some((mx) => Math.abs(x - mx) < 2.2);
  if (minorStepH > 0) {
    for (let h = minorStepH; h < trigH - 1e-6; h += minorStepH) {
      const pct = (h / trigH) * trigPct;
      const x = pctToX(pct);
      if (nearMilestone(x) || nearMajor(x)) continue;
      addTick(x, 4.5, 'lifeline-tick lifeline-tick-minor', 'minor');
    }
  }

  // Subtle vernier subdivisions inside the confirmation grace tail (trigPct..100%)
  const tailPct = 100 - trigPct;
  [0.33, 0.67].forEach((frac) => {
    const x = pctToX(trigPct + tailPct * frac);
    if (!nearMilestone(x)) {
      addTick(x, 4.5, 'lifeline-tick lifeline-tick-minor', 'minor');
    }
  });

  // Guaranteed dead-center milestone ticks
  addTick(milestoneXs[0], 10.5, 'lifeline-tick lifeline-tick-major lifeline-tick-start', 'major');
  addTick(milestoneXs[1], 11.5, 'lifeline-tick lifeline-tick-major lifeline-tick-warn', 'warn');
  addTick(milestoneXs[2], 11.5, 'lifeline-tick lifeline-tick-major lifeline-tick-trigger', 'trigger');
  addTick(milestoneXs[3], 10.5, 'lifeline-tick lifeline-tick-major lifeline-tick-end', 'end');
}

export function layoutRulerLabels(warnH, trigH, popupSec, warnPct, trigPct, widthOverride = 0) {
  const header = $('lifeline-header');
  const startLabel = $('ruler-start-label');
  const warnLabel = $('ruler-warn-label');
  const trigLabel = $('ruler-trigger-label');
  const endLabel = $('ruler-end-label');

  const popupShort = formatPopupShort(popupSec);
  const containerW = widthOverride > 0 ? widthOverride : (header ? header.clientWidth : 0);
  const isNarrow = (containerW > 0 && containerW < 440) || (containerW === 0 && window.innerWidth <= 480);

  if (warnLabel) warnLabel.textContent = t('overview.ruler_warn', { h: warnH });
  if (trigLabel) {
    trigLabel.textContent = t(
      isNarrow ? 'overview.ruler_trigger_compact' : 'overview.ruler_trigger',
      { h: trigH, p: popupShort }
    );
  }
  if (!warnLabel || !trigLabel) return;

  if (containerW <= 0) {
    warnLabel.style.left = `${warnPct.toFixed(2)}%`;
    warnLabel.style.transform = 'translateX(-50%)';
    trigLabel.style.left = `${trigPct.toFixed(2)}%`;
    trigLabel.style.transform = 'translateX(-50%)';
    return;
  }

  const gap = isNarrow ? 6 : 10;
  const wStart = startLabel ? startLabel.offsetWidth : 0;
  const wWarn = warnLabel.offsetWidth;
  const wTrig = trigLabel.offsetWidth;
  const wEnd = endLabel ? endLabel.offsetWidth : 0;

  const warnCenterX = (warnPct / 100) * containerW;
  const trigCenterX = (trigPct / 100) * containerW;

  // Ideal dead-center alignment over each milestone pin, clamped safely against neighbors
  const maxTrigLeft = Math.max(0, containerW - wEnd - gap - wTrig);
  const minTrigLeft = Math.min(maxTrigLeft, wStart + gap + wWarn + gap);
  const trigLeft = clamp(trigCenterX - wTrig / 2, minTrigLeft, maxTrigLeft);

  const maxWarnLeft = Math.max(0, trigLeft - gap - wWarn);
  const minWarnLeft = Math.min(maxWarnLeft, wStart + gap);
  const warnLeft = clamp(warnCenterX - wWarn / 2, minWarnLeft, maxWarnLeft);

  const warnShifted = Math.abs((warnLeft + wWarn / 2) - warnCenterX) > 3;
  const trigShifted = Math.abs((trigLeft + wTrig / 2) - trigCenterX) > 3;

  warnLabel.style.left = `${warnLeft.toFixed(1)}px`;
  warnLabel.style.transform = 'none';
  warnLabel.classList.toggle('is-shifted', warnShifted);

  trigLabel.style.left = `${trigLeft.toFixed(1)}px`;
  trigLabel.style.transform = 'none';
  trigLabel.classList.toggle('is-shifted', trigShifted);
}

function syncLifelineStaticLayout(warnH, trigH, popupSec, graceMin, warnPct, trigPct, { force = false } = {}) {
  if (store.getState().activeView !== 'overview') {
    _ctx.rulerGeometryKey = '';
    return;
  }

  let containerW = _ctx.rulerContainerWidth;
  if (force || containerW <= 0) {
    const header = $('lifeline-header');
    const measured = header ? Math.round(header.clientWidth) : 0;
    if (measured > 0) {
      containerW = measured;
      _ctx.rulerContainerWidth = measured;
    }
  }

  const key = `${containerW}|${warnH}|${trigH}|${popupSec}|${graceMin}|${getLang()}`;
  if (!force && containerW > 0 && key === _ctx.rulerGeometryKey) {
    return;
  }
  if (containerW > 0) {
    _ctx.rulerGeometryKey = key;
  }

  layoutRulerLabels(warnH, trigH, popupSec, warnPct, trigPct, containerW);
  renderLifelineScaleSvg(warnH, trigH, warnPct, trigPct, containerW);

  const safeZone = $('lifeline-zone-safe');
  const warnZone = $('ruler-warn-zone');
  const finalZone = $('ruler-final-zone');
  const pinWarn = $('lifeline-pin-warn');
  const pinTrig = $('lifeline-pin-trigger');

  if (safeZone) {
    safeZone.style.left = '0%';
    safeZone.style.width = `${warnPct.toFixed(3)}%`;
  }
  if (warnZone) {
    warnZone.style.left = `${warnPct.toFixed(3)}%`;
    warnZone.style.width = `${Math.max(0, trigPct - warnPct).toFixed(3)}%`;
  }
  if (finalZone) {
    finalZone.style.left = `${trigPct.toFixed(3)}%`;
    finalZone.style.width = `${Math.max(0, 100 - trigPct).toFixed(3)}%`;
  }
  if (pinWarn) pinWarn.style.left = `${warnPct.toFixed(3)}%`;
  if (pinTrig) pinTrig.style.left = `${trigPct.toFixed(3)}%`;
}

export function tickOverviewClock({ forceStaticLayout = false } = {}) {
  const st = store.getState();
  const b = st.bootstrap;
  if (!b || !b.status) return;
  const status = b.status;

  const warnH = isFiniteNum(status.warning_hours) && status.warning_hours > 0 ? status.warning_hours : 48;
  const trigH = isFiniteNum(status.trigger_hours) && status.trigger_hours > warnH ? status.trigger_hours : 72;
  const popupSec = isFiniteNum(status.popup_seconds) ? status.popup_seconds : 300;
  const graceMin = isFiniteNum(status.cloud_grace_minutes) ? status.cloud_grace_minutes : 15;

  const { tailPct, mainSpanPct, warnPct, trigPct, graceH } = computeLifelineGeometry(
    warnH,
    trigH,
    popupSec,
    graceMin
  );

  syncLifelineStaticLayout(warnH, trigH, popupSec, graceMin, warnPct, trigPct, {
    force: forceStaticLayout,
  });

  const elapsedSecSinceSync = st.lastSyncLocalMs > 0 ? Math.max(0, (Date.now() - st.lastSyncLocalMs) / 1000) : 0;
  const baseIdleSec = isFiniteNum(status.idle_hours) ? status.idle_hours * 3600 : 0;
  const liveIdleSec = (status.paused || status.trigger_locked) ? baseIdleSec : baseIdleSec + elapsedSecSinceSync;
  const idleWholeSec = Math.max(0, Math.floor(liveIdleSec));
  const liveIdleH = idleWholeSec / 3600;
  const remTriggerSec = Math.max(0, Math.round(trigH * 3600) - idleWholeSec);
  const remWarnH = Math.max(0, (Math.round(warnH * 3600) - idleWholeSec) / 3600);
  const remTrigH = remTriggerSec / 3600;

  // Breathing colon clock parts + semantic stage glow on #clock-well
  const parts = status.trigger_locked
    ? { h: '00', m: '00', s: '00' }
    : formatBigHMSParts(remTriggerSec);
  const elH = $('clock-h');
  const elM = $('clock-m');
  const elS = $('clock-s');
  if (elH) elH.textContent = parts.h;
  if (elM) elM.textContent = parts.m;
  if (elS) elS.textContent = parts.s;

  const bigClock = $('big-clock');
  const clockWell = $('clock-well');
  let stageName = 'normal';
  if (status.trigger_locked) {
    stageName = 'locked';
    if (bigClock) bigClock.className = 'big-clock mono is-danger is-locked';
  } else if (status.paused) {
    stageName = 'paused';
    if (bigClock) bigClock.className = 'big-clock mono is-muted is-paused';
  } else if (liveIdleH >= trigH) {
    stageName = 'danger';
    if (bigClock) bigClock.className = 'big-clock mono is-danger';
  } else if (liveIdleH >= warnH) {
    stageName = 'warn';
    if (bigClock) bigClock.className = 'big-clock mono is-warn';
  } else {
    stageName = 'normal';
    if (bigClock) bigClock.className = 'big-clock mono';
  }
  if (clockWell) clockWell.dataset.stage = stageName;

  const modeTag = $('clock-mode-tag');
  if (modeTag) {
    modeTag.textContent = status.trigger_locked
      ? 'LOCKED'
      : status.paused
        ? 'PAUSED'
        : status.armed
          ? 'ARMED'
          : 'DRILL';
  }

  const lastAliveStr = formatLocalDateTime(status.last_alive_utc, true);
  const srcStr = mapAliveSource(status.last_alive_source);
  const clockSub = $('clock-sub');
  if (clockSub) {
    if (status.trigger_locked) {
      clockSub.textContent = t('overview.clock_sub_locked');
    } else if (status.paused) {
      clockSub.textContent = t('overview.clock_sub_paused', { last: lastAliveStr });
    } else {
      clockSub.textContent = t('overview.clock_sub_tpl', {
        idle: formatIdleCompact(idleWholeSec),
        last: lastAliveStr,
        source: srcStr,
      });
    }
  }

  const stateLed = $('state-led');
  const stateHeading = $('state-heading');
  const nextChip = $('next-stage-chip');
  const phaseCap = $('phase-caption');

  if (status.trigger_locked) {
    if (stateLed) stateLed.className = 'led led-danger led-pulse';
    if (stateHeading) stateHeading.textContent = t('overview.stage_locked');
    if (nextChip) nextChip.textContent = t('overview.next_locked');
    if (phaseCap) phaseCap.textContent = t('overview.phase_locked');
  } else if (status.paused) {
    if (stateLed) stateLed.className = 'led led-idle';
    if (stateHeading) stateHeading.textContent = t('overview.stage_paused');
    if (nextChip) nextChip.textContent = t('overview.next_paused');
    if (phaseCap) phaseCap.textContent = t('overview.phase_paused');
  } else if (liveIdleH >= trigH) {
    if (stateLed) stateLed.className = 'led led-danger led-pulse';
    if (stateHeading) stateHeading.textContent = t('overview.stage_confirm');
    if (nextChip) nextChip.textContent = t('overview.next_trigger', { time: formatCompactCountdown(0) });
    if (phaseCap) phaseCap.textContent = t('overview.phase_final');
  } else if (liveIdleH >= warnH) {
    if (stateLed) stateLed.className = 'led led-warn led-pulse';
    if (stateHeading) stateHeading.textContent = t('overview.stage_warning');
    if (nextChip) nextChip.textContent = t('overview.next_trigger', { time: formatCompactCountdown(remTrigH) });
    if (phaseCap) phaseCap.textContent = t('overview.phase_warn');
  } else {
    if (stateLed) stateLed.className = 'led led-ok led-pulse';
    if (stateHeading) stateHeading.textContent = status.snoozed ? t('overview.stage_snoozed') : t('overview.stage_active');
    if (nextChip) nextChip.textContent = t('overview.next_warn', { time: formatCompactCountdown(remWarnH) });
    if (phaseCap) phaseCap.textContent = t('overview.phase_normal');
  }

  // Piecewise scale mapping: 0..trigH -> 0..mainSpanPct, grace tail -> mainSpanPct..100%
  let fillPct = 0;
  if (status.trigger_locked) {
    fillPct = 100;
  } else if (liveIdleH <= trigH) {
    fillPct = clamp((liveIdleH / trigH) * mainSpanPct, 0, mainSpanPct);
  } else {
    fillPct = clamp(mainSpanPct + ((liveIdleH - trigH) / graceH) * tailPct, mainSpanPct, 100);
  }

  const zoneTone = (status.trigger_locked || liveIdleH >= trigH)
    ? ' is-danger'
    : liveIdleH >= warnH
      ? ' is-warn'
      : '';

  const needlePct = clamp(fillPct, 0, 100);
  const scaleFill = $('scale-fill');
  const scaleNeedle = $('scale-needle');
  const startLabel = $('ruler-start-label');
  if (scaleFill) {
    scaleFill.style.width = `${needlePct.toFixed(2)}%`;
    scaleFill.className = `lifeline-elapsed${zoneTone}`;
  }
  if (scaleNeedle) {
    scaleNeedle.style.left = `${needlePct.toFixed(2)}%`;
    scaleNeedle.className = `lifeline-needle${zoneTone}`;
  }
  if (startLabel) {
    startLabel.classList.toggle('is-needle-parked', needlePct < 1.5);
  }
}

/**
 * Reset in-memory live display anchor when the user interacts with the
 * live local console while OS-idle monitoring is enabled (never mutates Demo,
 * paused, snoozed, trigger-locked, or os_idle_enabled=false sessions).
 */
export function recordLocalOsActivity() {
  const st = store.getState();
  const b = st.bootstrap;
  if (!b || !b.status || st.demoMode || b.demo_mode) return false;
  const actCfg = (b.config && b.config.activity) || {};
  if (actCfg.os_idle_enabled === false) return false;
  const status = b.status;
  if (status.paused || status.trigger_locked || status.snoozed) return false;

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const trigH = isFiniteNum(status.trigger_hours) && status.trigger_hours > 0 ? status.trigger_hours : 72;
  const warnH = isFiniteNum(status.warning_hours) && status.warning_hours > 0 ? status.warning_hours : 48;

  status.idle_hours = 0;
  status.remaining_to_trigger_hours = trigH;
  status.remaining_to_warning_hours = warnH;
  status.last_alive_utc = nowIso;
  status.last_alive_source = 'os_idle';

  if (Array.isArray(status.activity_signals)) {
    status.activity_signals.forEach((sig) => {
      const src = String(sig.source || '').toLowerCase();
      if (src.includes('os_idle') || src.includes('win32') || src.includes('darwin') || src.includes('linux')) {
        sig.idle_seconds = 0;
        sig.healthy = true;
      }
    });
  }

  st.lastSyncLocalMs = nowMs;

  if (st.activeView === 'overview') {
    renderLivenessSignals(status.activity_signals || [], actCfg);
    tickOverviewClock();
  }
  return true;
}

function renderInterlock(b) {
  const status = b.status || {};
  const locked = Boolean(status.trigger_locked);
  const armed = Boolean(status.armed);

  const toggle = $('metal-toggle');
  const cover = $('safety-cover');
  if (toggle) {
    toggle.classList.toggle('is-armed', armed);
    toggle.disabled = locked;
  }
  if (cover) cover.disabled = locked;
  if (locked && store.getState().coverOpen) setCoverOpen(false);

  const armLed = $('arm-led');
  const armLedText = $('arm-led-text');
  const armTitle = $('arm-title');
  const armDesc = $('arm-desc');

  if (locked) {
    if (armLed) armLed.className = 'led led-danger led-pulse';
    if (armLedText) {
      armLedText.textContent = t('interlock.locked_label');
      armLedText.className = 'mono interlock-led-label is-armed';
    }
    if (armTitle) armTitle.textContent = t('interlock.title_locked');
    if (armDesc) armDesc.textContent = t('interlock.desc_locked');
  } else if (armed) {
    if (armLed) armLed.className = 'led led-armed led-pulse';
    if (armLedText) {
      armLedText.textContent = t('interlock.armed_label');
      armLedText.className = 'mono interlock-led-label is-armed';
    }
    if (armTitle) armTitle.textContent = t('interlock.title_armed');
    if (armDesc) armDesc.textContent = t('interlock.desc_armed');
  } else {
    if (armLed) armLed.className = 'led led-safe';
    if (armLedText) {
      armLedText.textContent = t('interlock.safe_label');
      armLedText.className = 'mono interlock-led-label';
    }
    if (armTitle) armTitle.textContent = t('interlock.title_safe');
    if (armDesc) armDesc.textContent = t('interlock.desc_safe');
  }
}

function renderArchiveBay(b) {
  const status = b.status || {};
  const repo = b.repo || {};
  const audit = b.audit || {};
  const cfg = b.config || {};
  const archCfg = cfg.archive || {};

  const encBadge = $('backup-encrypted-badge');
  const encrypted = Boolean(audit.encrypted || archCfg.encryption_enabled);
  if (encBadge) encBadge.classList.toggle('is-hidden', !encrypted);

  const auditBadge = $('backup-audit-badge');
  if (audit.available) {
    setTag(
      auditBadge,
      audit.passed ? t('archive.audit_pass') : t('archive.audit_fail'),
      audit.passed ? 'tag-ok' : 'tag-danger'
    );
  } else {
    setTag(auditBadge, t('archive.audit_none'), 'tag-neutral');
  }

  const setText = (id, val) => {
    const el = $(id);
    if (el) el.textContent = val;
  };
  setText('val-backup-size', formatBytes(status.last_backup_size_bytes));
  setText('val-backup-cycle', t('archive.cycle_fmt', { days: status.backup_interval_days || 7 }));
  setText('val-last-backup', formatLocalDateTime(status.last_backup_utc, true));

  // Fully localized adapter scope readout (zero raw English 'WL' or 'scan_only' in zh!)
  if (archCfg.adapter === 'folder') {
    const piiMode = (archCfg.folder && archCfg.folder.pii_mode) === 'scrub_and_audit'
      ? t('archive.scope_folder_scrub')
      : t('archive.scope_folder_scan');
    setText('val-archive-scope', t('archive.scope_folder', { mode: piiMode }));
  } else {
    const ab = archCfg.astrbot || {};
    const wlCount = Array.isArray(ab.whitelist_groups) ? ab.whitelist_groups.length : 0;
    const privPol = ab.private_chat_policy || 'strip_all';
    if (privPol === 'strip_all') {
      setText('val-archive-scope', t('archive.scope_astrbot', { wl: wlCount }));
    } else {
      const privLabel = t(`private.mode.${privPol}_short`);
      setText('val-archive-scope', t('archive.scope_astrbot_priv', { wl: wlCount, priv: privLabel }));
    }
  }

  const leakEl = $('val-leak-summary');
  if (leakEl) {
    if (!audit.available) {
      leakEl.textContent = '--';
      leakEl.className = 'mono';
      leakEl.removeAttribute('data-goto');
      leakEl.removeAttribute('role');
      leakEl.removeAttribute('tabindex');
      setTooltip(leakEl, {});
    } else if (audit.passed) {
      const gates = Array.isArray(audit.gates) ? audit.gates : [];
      const passed = gates.filter((g) => g.passed).length;
      leakEl.textContent = `${t('archive.leaks_clean', { passed, total: gates.length || 7 })} →`;
      leakEl.className = 'mono is-ok is-clickable leak-summary-link';
      leakEl.setAttribute('data-goto', 'audit');
      leakEl.setAttribute('role', 'button');
      leakEl.setAttribute('tabindex', '0');
      setTooltip(leakEl, { body: t('archive.leaks_goto_tip') });
    } else {
      leakEl.textContent = `${t('archive.leaks_hits', { hits: audit.total_hits || 0 })} →`;
      leakEl.className = 'mono is-danger is-clickable leak-summary-link';
      leakEl.setAttribute('data-goto', 'audit');
      leakEl.setAttribute('role', 'button');
      leakEl.setAttribute('tabindex', '0');
      setTooltip(leakEl, { body: t('archive.leaks_goto_tip') });
    }
  }

  const sha = status.last_backup_sha256 || audit.archive_sha256 || '';
  const shaEl = $('val-backup-sha');
  if (shaEl) {
    shaEl.textContent = sha ? `${sha.slice(0, 12)}…` : '--';
    if (sha) shaEl.setAttribute('data-tooltip', sha);
    else shaEl.removeAttribute('data-tooltip');
  }
  const copyBtn = $('btn-copy-sha-mini');
  if (copyBtn) {
    copyBtn.disabled = !sha;
    copyBtn.dataset.sha = sha;
  }

  const slug = (repo.slug || '').trim();
  const repoUrl = slug ? `https://github.com/${slug}` : '';
  setSafeHref($('link-repo'), repoUrl);
  setSafeHref($('link-releases'), repoUrl ? `${repoUrl}/releases` : '');
  setSafeHref($('link-actions'), repoUrl ? `${repoUrl}/actions` : '');
}

function layoutInitialRuler({ force = false } = {}) {
  const { warnPct, trigPct } = computeLifelineGeometry(48, 72, 300, 15);
  syncLifelineStaticLayout(48, 72, 300, 15, warnPct, trigPct, { force });
}

export function renderOverview() {
  const b = store.getState().bootstrap;
  if (!b) {
    layoutInitialRuler();
    return;
  }
  const status = b.status || {};
  const cfg = b.config || {};
  const actCfg = cfg.activity || {};
  const popupShort = formatPopupShort(status.popup_seconds);

  const popupSub = $('popup-sub');
  if (popupSub) popupSub.textContent = t('overview.btn_popup_sub', { p: popupShort });

  const pauseTitle = $('pause-title');
  const pauseSub = $('pause-sub');
  const pauseIcon = $('pause-icon-slot');
  if (pauseTitle && pauseSub) {
    if (status.paused) {
      pauseTitle.textContent = t('overview.btn_resume');
      pauseSub.textContent = t('overview.btn_resume_sub');
      if (pauseIcon) mountIcon(pauseIcon, 'play', { size: 14 });
    } else {
      pauseTitle.textContent = t('overview.btn_pause');
      pauseSub.textContent = t('overview.btn_pause_sub');
      if (pauseIcon) mountIcon(pauseIcon, 'pause', { size: 14 });
    }
  }

  const btnKa = $('btn-keepalive');
  const btnPause = $('btn-pause-resume');
  if (btnKa) btnKa.disabled = Boolean(status.trigger_locked);
  if (btnPause) {
    btnPause.disabled = Boolean(status.trigger_locked);
    btnPause.classList.toggle('is-resume-needed', Boolean(status.paused && !status.trigger_locked));
  }

  renderLivenessSignals(status.activity_signals || [], actCfg);
  renderInterlock(b);
  renderArchiveBay(b);
  renderLogStatusBadge();

  const msgText = (b.message && b.message.text) ? b.message.text.trim() : '';
  const firstLine = (msgText.split(/\r?\n/).find((l) => l.trim()) || '--').replace(/^#+\s*/, '');
  const quoteEl = $('sealed-note-quote');
  if (quoteEl) quoteEl.textContent = firstLine;

  tickOverviewClock();
}

export function initOverview(callbacks = {}) {
  _ctx.onRefresh = callbacks.onRefresh || null;
  _ctx.onOpenArmModal = callbacks.onOpenArmModal || null;
  _ctx.onRequestDisarm = callbacks.onRequestDisarm || null;
  _ctx.onSwitchView = callbacks.onSwitchView || null;

  const bind = (id, fn) => {
    const el = $(id);
    if (el) el.addEventListener('click', fn);
  };

  bind('btn-keepalive', handleKeepalive);
  bind('btn-pause-resume', () => handlePauseResume());
  bind('btn-preview-popup', handlePreviewPopup);
  bind('btn-backup-sync', () => triggerBackupSync('main'));
  bind('btn-test-notify', handleTestNotify);
  bind('btn-copy-sha-mini', async () => {
    const btn = $('btn-copy-sha-mini');
    const ok = await api.copyText(btn && btn.dataset.sha);
    flashCopyButton(btn, ok);
    showToast(t(ok ? 'toast.copy_ok' : 'toast.copy_fail'), ok ? 'ok' : 'warn', 2200);
  });

  const leakEl = $('val-leak-summary');
  if (leakEl) {
    const jumpAudit = () => {
      if (leakEl.getAttribute('data-goto') === 'audit' && typeof _ctx.onSwitchView === 'function') {
        _ctx.onSwitchView('audit');
      }
    };
    leakEl.addEventListener('click', jumpAudit);
    leakEl.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        if (leakEl.getAttribute('data-goto') === 'audit') {
          ev.preventDefault();
          jumpAudit();
        }
      }
    });
  }

  // 3D Safety Cover Interlock
  bind('safety-cover', () => {
    const st = store.getState().status || {};
    if (st.trigger_locked) return;
    setCoverOpen(true);
  });
  bind('btn-close-cover', () => setCoverOpen(false));
  bind('switch-footer-zone', () => {
    if (store.getState().coverOpen) setCoverOpen(false);
  });
  bind('metal-toggle', () => {
    const st = store.getState().status || {};
    if (st.trigger_locked) return;
    if (!store.getState().coverOpen) {
      const housing = $('guard-housing');
      if (housing) {
        housing.classList.remove('is-shaking');
        void housing.offsetWidth;
        housing.classList.add('is-shaking');
      }
      showToast(t('interlock.toast_open_cover_first'), 'warn', 2400);
      return;
    }
    if (st.armed) {
      if (typeof _ctx.onRequestDisarm === 'function') _ctx.onRequestDisarm();
    } else if (typeof _ctx.onOpenArmModal === 'function') {
      _ctx.onOpenArmModal();
    }
  });

  // SSE Log Drawer
  bind('btn-toggle-log', () => {
    const btn = $('btn-toggle-log');
    const isOpen = btn && btn.getAttribute('aria-expanded') === 'true';
    setLogDrawerOpen(!isOpen);
  });
  bind('btn-clear-log', () => {
    const out = $('log-output');
    if (!out) return;
    clearEl(out);
    const empty = document.createElement('div');
    empty.className = 'log-empty';
    empty.setAttribute('data-i18n', 'log.empty');
    empty.textContent = t('log.empty');
    out.appendChild(empty);
    updatePipelineStage($('log-pipeline'), 'reset');
  });

  const lifelineHeader = $('lifeline-header');
  if (typeof ResizeObserver === 'function' && lifelineHeader) {
    _ctx.rulerResizeObserver = new ResizeObserver((entries) => {
      const w = entries && entries[0] && entries[0].contentRect
        ? Math.round(entries[0].contentRect.width)
        : 0;
      if (w <= 0) {
        _ctx.rulerContainerWidth = 0;
        _ctx.rulerGeometryKey = '';
        return;
      }
      if (w !== _ctx.rulerContainerWidth) {
        _ctx.rulerContainerWidth = w;
        _ctx.rulerGeometryKey = '';
        if (store.getState().activeView === 'overview') {
          if (store.getState().bootstrap) tickOverviewClock();
          else layoutInitialRuler();
        }
      }
    });
    _ctx.rulerResizeObserver.observe(lifelineHeader);
  } else {
    window.addEventListener('resize', () => {
      _ctx.rulerGeometryKey = '';
      if (store.getState().activeView === 'overview') {
        if (store.getState().bootstrap) tickOverviewClock({ forceStaticLayout: true });
        else layoutInitialRuler({ force: true });
      }
    });
  }

  layoutInitialRuler({ force: true });
  requestAnimationFrame(() => {
    if (!store.getState().bootstrap) layoutInitialRuler({ force: true });
  });
  renderLogStatusBadge();
}
